"""Run ONLY in the isolated cloned database, not the live lab."""
import os
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'jumpserver.settings')

from django.conf import settings

assert settings.DATABASES['default']['HOST'] == 'pg-v7-test', 'Unexpected database host'
assert settings.DATABASES['default']['NAME'] == 'pam_v7_test', 'Unexpected database name'
assert os.environ.get('PAM_V7_ENABLE_APPROVAL') == '1'
import django
django.setup()

import unittest
from datetime import timedelta
from uuid import uuid4
from django.core.management import call_command
from django.test import SimpleTestCase
from django.test.utils import setup_test_environment, teardown_test_environment
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from accounts.models import Account
from assets.models import Asset, Platform
from assets.models.asset.common import Protocol as AssetProtocol
from authentication.models import ConnectionToken
from orgs.models import Organization
from orgs.utils import tmp_to_org, tmp_to_root_org
from perms.api.asset_catalog import AssetCatalogViewSet
from perms.const import ActionChoices
from perms.models import AssetPermission
from perms.models.asset_access_request import AssetAccessRequest
from perms.utils.asset_elevation import is_requester
from perms.utils.asset_elevation_review import eligible_creator
from perms.utils.asset_perm import PermAssetDetailUtil
from users.models import User

print('===== DJANGO CHECK / MIGRATION ON ISOLATED COPY =====', flush=True)
call_command('check')
call_command('makemigrations', 'perms', check=True, dry_run=True)
# Existing Request records must survive the cleanup migration.
from django.db import connection
from django.contrib.auth.models import Permission
with connection.cursor() as cursor:
    cursor.execute('SELECT count(*) FROM perms_assetaccessrequest')
    before = cursor.fetchone()[0]
call_command('migrate', 'perms', '0018_remove_asset_visibility_policy', interactive=False)
with connection.cursor() as cursor:
    cursor.execute('SELECT count(*) FROM perms_assetaccessrequest')
    assert cursor.fetchone()[0] == before, 'Request history changed'
    assert 'perms_assetvisibilitypolicy' not in connection.introspection.table_names(cursor)
assert not Permission.objects.filter(content_type__app_label='perms', content_type__model='assetvisibilitypolicy').exists()
print('PASS: Visibility removed; Request history retained', flush=True)

print('===== SIMPLE TESTS =====', flush=True)
suite = unittest.defaultTestLoader.loadTestsFromNames([
    'perms.tests_asset_elevation', 'perms.tests_asset_elevation_grant',
    'perms.tests_asset_elevation_runtime', 'perms.tests_asset_elevation_overlay',
    'perms.tests_asset_elevation_retry',
])
assert suite.countTestCases() == 19
setup_test_environment()
try:
    result = unittest.TextTestRunner(verbosity=2).run(suite)
finally:
    teardown_test_environment()
assert result.wasSuccessful()

factory = APIRequestFactory()
with tmp_to_root_org():
    admin = User.objects.get(username=os.environ.get('PAM_V7_TEST_REVIEWER', 'admin'))
    user = User.objects.get(username=os.environ.get('PAM_V7_TEST_REQUESTER', 'user-operator'))
    org = Organization.objects.get(pk=Organization.DEFAULT_ID)

def api(actor, method, action, path, payload=None, **kwargs):
    with tmp_to_org(org):
        request = getattr(factory, method)(path, data=payload, format='json')
        force_authenticate(request, user=actor)
        response = AssetCatalogViewSet.as_view({method: action})(request, **kwargs)
        return response

def expect(response, *codes):
    assert response.status_code in codes, (response.status_code, response.data)
    return response.data

def make_asset(protocols):
    platform = Platform.objects.all()
    for protocol in protocols:
        platform = platform.filter(protocols__name=protocol)
    platform = platform.first()
    assert platform, ('No platform with protocols', protocols)
    asset = Asset.objects.create(name='V7 isolated ' + str(uuid4())[:12],
                                 address='192.0.2.100', platform=platform, is_active=True)
    # Some native save hooks may already populate the protocol relation.
    for protocol, port in protocols.items():
        if not asset.protocols.filter(name=protocol).exists():
            AssetProtocol.objects.create(asset=asset, name=protocol, port=port)
    account = Account.objects.create(asset=asset, name='V7 isolated account',
                                     username='pam-v7-test', secret_type='password', is_active=True)
    source = AssetPermission.objects.create(
        name='V7 isolated source ' + str(uuid4())[:12], creator_user_id=admin.pk,
        accounts=[account.username], protocols=['all'], actions=0,
        date_start=timezone.now()-timedelta(minutes=1),
        date_expired=timezone.now()+timedelta(hours=2),
        is_active=True, from_ticket=False,
    )
    source.users.add(user)
    source.assets.add(asset)
    return asset, account, source

def submit(asset, account, source, protocol, actions, duration=10):
    path = f'/api/v1/perms/asset-catalog/{asset.pk}/'
    options = expect(api(user, 'get', 'request_options', path+'request-options/', pk=str(asset.pk)), 200)
    selected = next(o for o in options['options'] if
                    o['account_id'] == str(account.pk) and o['protocol'] == protocol
                    and o['source_authorization_id'] == str(source.pk))
    assert actions & ~selected['requestable_actions'] == 0, selected
    payload = {'client_request_id': str(uuid4()), 'account_id': str(account.pk),
               'source_authorization_id': str(source.pk), 'protocol': protocol,
               'actions': actions, 'duration_minutes': duration, 'reason': 'Isolated integration test'}
    data = expect(api(user, 'post', 'submit_access_request', path+'access-requests/',
                      payload, pk=str(asset.pk)), 201)
    assert data['status'] == 'pending'
    return data['id']

def approve(req_id):
    path = f'/api/v1/perms/asset-catalog/review-requests/{req_id}/decision/'
    # Normal users cannot approve even a request that they own.
    expect(api(user, 'post', 'review_request_decision', path,
               {'decision':'approve'}, request_id=req_id), 403)
    data = expect(api(admin, 'post', 'review_request_decision', path,
                      {'decision':'approve'}, request_id=req_id), 200)
    assert data['authorization_granted'] is True and data['status'] == 'approved', data
    expect(api(admin, 'post', 'review_request_decision', path,
               {'decision':'approve'}, request_id=req_id), 409)
    record = AssetAccessRequest.objects.get(pk=req_id)
    grant = AssetPermission.objects.get(pk=record.granted_authorization_id)
    assert grant.elevation_request_id == record.pk
    assert list(grant.users.values_list('pk',flat=True)) == [user.pk]
    assert list(grant.assets.values_list('pk',flat=True)) == [record.asset_id]
    assert grant.actions == record.actions and grant.protocols == [record.protocol]
    return record, grant

def resolved(asset, account, protocol):
    # Exact resolver used by ConnectionToken, not aggregated My Assets data.
    return ConnectionToken.get_user_permed_account(user, asset, str(account.pk), protocol)

def actions(asset, account, protocol):
    row = resolved(asset, account, protocol)
    return int(row.actions) if row else 0

with tmp_to_org(org):
    assert eligible_creator(admin, org.pk), 'Reviewer is not an eligible System Admin'
    assert is_requester(user, org.pk), 'Requester is not an eligible normal user'
    # THIS IS THE ISOLATED COPY ONLY. Remove unrelated native grants from test
    # resolution so existing root-node policies cannot affect the fixtures.
    AssetPermission.objects.filter(org_id=org.pk).update(is_active=False)
    asset, account, source = make_asset({'ssh':22,'sftp':22})
    path = f'/api/v1/perms/asset-catalog/{asset.pk}/'
    expect(api(user, 'get', 'retrieve', path, pk=str(asset.pk)), 200)
    assert actions(asset, account, 'ssh') == 0
    assert actions(asset, account, 'sftp') == 0

    other = Account.objects.create(asset=asset, name='Unassigned account',
                                   username='pam-v7-unassigned', secret_type='password', is_active=True)
    options = expect(api(user, 'get', 'request_options', path+'request-options/', pk=str(asset.pk)), 200)
    assert all(o['account_id'] != str(other.pk) for o in options['options'])
    payload = {'client_request_id': str(uuid4()), 'account_id': str(other.pk),
               'source_authorization_id': str(source.pk), 'protocol': 'ssh',
               'actions': 1, 'duration_minutes': 1, 'reason': 'Unauthorized account test'}
    expect(api(user, 'post', 'submit_access_request', path+'access-requests/', payload, pk=str(asset.pk)), 400)
    # A second source covering only another account cannot approve the first.
    other_source = AssetPermission.objects.create(
        name='Other source '+str(uuid4())[:12], creator_user_id=admin.pk,
        accounts=[other.username], protocols=['all'], actions=0,
        date_start=timezone.now()-timedelta(minutes=1), date_expired=timezone.now()+timedelta(hours=2),
    )
    other_source.users.add(user)
    other_source.assets.add(asset)
    payload.update(client_request_id=str(uuid4()), account_id=str(account.pk), source_authorization_id=str(other_source.pk))
    expect(api(user, 'post', 'submit_access_request', path+'access-requests/', payload, pk=str(asset.pk)), 400)
    other_source.delete()
    print('PASS: Unauthorized account and mismatched source rejected', flush=True)
    ssh_request = submit(asset, account, source, 'ssh', 1)
    ssh_record, ssh_grant = approve(ssh_request)
    assert actions(asset, account, 'ssh') == 1
    assert actions(asset, account, 'sftp') == 0
    util = PermAssetDetailUtil(user, asset)
    assert account.pk in {a.pk for a in util.get_display_permed_accounts_for_user()}
    assert 'ssh' in set(util.get_display_permed_protocols_for_user().values_list('name', flat=True))
    assert not util.check_perm_actions(account.username, [ActionChoices.connect])
    print('PASS: View-only -> SSH Connect; display only; generic resolver isolated', flush=True)

    share_id = submit(asset, account, source, 'ssh', 64, duration=2)
    share_record, share_grant = approve(share_id)
    assert share_record.connect_grant_id == ssh_grant.pk
    assert actions(asset, account, 'ssh') == 65
    options = expect(api(user, 'get', 'request_options', path+'request-options/', pk=str(asset.pk)), 200)['options']
    assert next(o for o in options if o['protocol']=='ssh')['requestable_actions'] == 0
    assert next(o for o in options if o['protocol']=='sftp')['requestable_actions'] == 39
    print('PASS: SSH Share after temporary Connect; full SSH disabled', flush=True)
    sftp_request = submit(asset, account, source, 'sftp', 1)
    sftp_record, sftp_grant = approve(sftp_request)
    assert actions(asset, account, 'sftp') == 1
    upload_id = submit(asset, account, source, 'sftp', 2, duration=2)
    upload_record, upload_grant = approve(upload_id)
    assert upload_record.connect_grant_id == sftp_grant.pk
    assert actions(asset, account, 'sftp') == 3
    assert actions(asset, account, 'ssh') == 65
    assert resolved(asset, account, 'sftp').date_expired <= upload_grant.date_expired
    options = expect(api(user, 'get', 'request_options', path+'request-options/', pk=str(asset.pk)), 200)['options']
    assert next(o for o in options if o['protocol']=='sftp')['requestable_actions'] == 36
    # Expire the original connector only. No transfer-only elevation survives.
    AssetPermission.objects.filter(pk=sftp_grant.pk).update(date_expired=timezone.now()-timedelta(seconds=1))
    assert actions(asset, account, 'sftp') == 0
    # A new temporary Connect must not reactivate the older dependent Upload.
    fresh_id = submit(asset, account, source, 'sftp', 1)
    fresh_record, fresh_grant = approve(fresh_id)
    assert actions(asset, account, 'sftp') == 1
    print('PASS: SFTP incremental permissions and exact Connect dependency', flush=True)
    source.refresh_from_db()
    assert source.actions == 0 and source.accounts == [account.username]
    print('PASS: SFTP Connect + Upload; no change to base or SSH rights', flush=True)

    source.is_active = False
    source.save(update_fields=['is_active'])
    source.is_active = True
    source.save(update_fields=['is_active'])
    for rec in (ssh_record,sftp_record,share_record,upload_record,fresh_record):
        rec.refresh_from_db()
        assert rec.revoked_at is not None
    assert actions(asset, account, 'ssh') == 0 and actions(asset, account, 'sftp') == 0
    print('PASS: Source revoked then restored; grants remain revoked', flush=True)

    source.accounts = [account.username]
    source.protocols = ['sftp']
    source.actions = 1
    source.save(update_fields=['accounts','protocols','actions'])
    delta_id = submit(asset,account,source,'sftp',2)
    delta, grant = approve(delta_id)
    assert actions(asset,account,'sftp') == 3
    assert resolved(asset, account, 'sftp').date_expired <= grant.date_expired
    # Change only the grant's expiry without model save (simulate elapsed time).
    AssetPermission.objects.filter(pk=grant.pk).update(date_expired=timezone.now()-timedelta(seconds=1))
    assert actions(asset,account,'sftp') == 1
    print('PASS: Temporary action expires; original Connect survives', flush=True)

    rename_id = submit(asset,account,source,'sftp',2)
    rename, _ = approve(rename_id)
    account.username = 'pam-v7-renamed'
    account.save(update_fields=['username'])
    account.username = 'pam-v7-test'
    account.save(update_fields=['username'])
    rename.refresh_from_db()
    assert rename.revoked_at is not None
    assert actions(asset,account,'sftp') == 1
    print('PASS: Account renamed/restored; grant does not revive', flush=True)

    rdp_asset, rdp_account, rdp_source = make_asset({'rdp':3389})
    rdp_id = submit(rdp_asset,rdp_account,rdp_source,'rdp',1|8)
    rdp_record, rdp_grant = approve(rdp_id)
    assert actions(rdp_asset,rdp_account,'rdp') == 9
    assert resolved(rdp_asset,rdp_account,'rdp').date_expired <= rdp_grant.date_expired
    rdp_asset.protocols.filter(name='rdp').delete()
    AssetProtocol.objects.create(asset=rdp_asset,name='rdp',port=3389)
    rdp_record.refresh_from_db()
    assert rdp_record.revoked_at is not None
    assert actions(rdp_asset,rdp_account,'rdp') == 0
    print('PASS: RDP Connect + Copy resolver; protocol deletion/restoration', flush=True)

with tmp_to_org(org):
    late_asset, late_account, late_source = make_asset({'ssh':22,'sftp':22})
    path = f'/api/v1/perms/asset-catalog/{late_asset.pk}/'
    catalog = '/api/v1/perms/asset-catalog/'
    options = expect(api(user, 'get', 'request_options', path+'request-options/', pk=str(late_asset.pk)), 200)
    assert {o['protocol'] for o in options['current_permissions']} >= {'ssh','sftp'}
    listed = expect(api(user, 'get', 'list', catalog, {'name__icontains': late_asset.name, 'address': late_asset.address, 'protocol': 'sftp'}), 200)
    assert [str(row['id']) for row in listed['results']] == [str(late_asset.pk)]
    listed = expect(api(user, 'get', 'list', catalog, {'name': late_asset.name, 'protocol': 'rdp'}), 200)
    assert not listed['results']
    print('PASS: Scoped multi-field asset search and View-only snapshot', flush=True)
    connector_id = submit(late_asset, late_account, late_source, 'sftp', 1, duration=30)
    _, connector = approve(connector_id)
    options = expect(api(user, 'get', 'request_options', path+'request-options/', pk=str(late_asset.pk)), 200)
    selected = next(o for o in options['options'] if o['protocol']=='sftp')
    assert selected['hard_max_duration_minutes'] - selected['max_duration_minutes'] == 5, selected
    snapshot = next(o for o in options['current_permissions'] if o['protocol']=='sftp')
    assert snapshot['current_actions'] == 1, snapshot
    late_id = submit(late_asset, late_account, late_source, 'sftp', 2, duration=20)
    cancel_retry_id = submit(late_asset, late_account, late_source, 'sftp', 4, duration=20)
    decision_path = f'{catalog}review-requests/{late_id}/decision/'
    # Cannot allow retry while the original request still fits.
    expect(api(admin, 'post', 'review_request_decision', decision_path,
               {'decision':'reject','reason':'Not late','rerequest':True}, request_id=late_id), 400)
    AssetPermission.objects.filter(pk=connector.pk).update(date_expired=timezone.now()+timedelta(minutes=8))
    payload = {'client_request_id': str(uuid4()), 'account_id': str(late_account.pk),
               'source_authorization_id': str(late_source.pk), 'protocol': 'sftp',
               'actions': 4, 'duration_minutes': 20, 'reason': 'Stale form'}
    failure = expect(api(user,'post','submit_access_request',path+'access-requests/',payload,pk=str(late_asset.pk)),400)
    assert str(failure['code']) == 'connect_window', failure
    failure = expect(api(admin, 'post','review_request_decision',decision_path,{'decision':'approve'},request_id=late_id),400)
    assert str(failure['code']) == 'connect_window', failure
    assert AssetAccessRequest.objects.get(pk=late_id).status == 'pending'
    expect(api(admin,'post','review_request_decision',decision_path,{'decision':'reject','reason':'Connect window elapsed','rerequest':True},request_id=late_id),200)
    cancel_decision_path = f'{catalog}review-requests/{cancel_retry_id}/decision/'
    expect(api(admin,'post','review_request_decision',cancel_decision_path,{'decision':'reject','reason':'Connect window elapsed','rerequest':True},request_id=cancel_retry_id),200)
    cancel_path = f'{catalog}my-requests/{cancel_retry_id}/cancel-re-request/'
    expect(api(admin,'post','cancel_rerequest',cancel_path,{},request_id=cancel_retry_id),403)
    expect(api(user,'post','cancel_rerequest',cancel_path,{},request_id=str(uuid4())),404)
    result = expect(api(user,'post','cancel_rerequest',cancel_path,{},request_id=cancel_retry_id),200)
    assert result['can_rerequest'] is False and result['status'] == 'rejected'
    expect(api(user,'post','cancel_rerequest',cancel_path,{},request_id=cancel_retry_id),200)
    expect(api(user,'post','rerequest',f'{catalog}my-requests/{cancel_retry_id}/re-request/',{},request_id=cancel_retry_id),404)
    cancelled_parent = AssetAccessRequest.objects.get(pk=cancel_retry_id)
    assert cancelled_parent.status == 'rejected' and not cancelled_parent.rerequest_allowed
    assert cancelled_parent.decision_reason == 'Connect window elapsed'
    assert not AssetAccessRequest.objects.filter(parent_request_id=cancel_retry_id).exists()
    detail = expect(api(user,'get','my_request_detail',f'{catalog}my-requests/{cancel_retry_id}/',request_id=cancel_retry_id),200)
    assert detail['can_rerequest'] is False
    print('PASS: Cancel re-request persists, preserves rejected history, and blocks retry',flush=True)
    retry_path = f'{catalog}my-requests/{late_id}/re-request/'
    child = expect(api(user,'post','rerequest',retry_path,{},request_id=late_id),201)
    assert child['actions'] == 3 and child['duration_minutes'] == 20 and str(child['parent_request_id']) == str(late_id)
    again = expect(api(user,'post','rerequest',retry_path,{},request_id=late_id),200)
    assert child['id'] == again['id']
    assert AssetAccessRequest.objects.filter(parent_request_id=late_id).count() == 1
    expect(api(user,'post','cancel_rerequest',f'{catalog}my-requests/{late_id}/cancel-re-request/',{},request_id=late_id),409)
    assert actions(late_asset,late_account,'sftp') == 1
    tree = expect(api(user,'get','my_requests',catalog+'my-requests/',{'tree':'1','status':'pending','asset_id':str(late_asset.pk)}),200)
    parent = next(row for row in tree['results'] if str(row['id']) == str(late_id))
    assert len(parent['children']) == 1 and parent['children'][0]['id'] == child['id']
    tree = expect(api(admin,'get','review_requests',catalog+'review-requests/',{'tree':'1','status':'pending'}),200)
    parent = next(row for row in tree['results'] if str(row['id']) == str(late_id))
    assert parent['children'][0]['id'] == child['id']
    _, new_grant = approve(child['id'])
    assert actions(late_asset,late_account,'sftp') == 3
    connector.refresh_from_db()
    assert new_grant.date_expired > connector.date_expired
    assert AssetAccessRequest.objects.get(pk=late_id).status == 'rejected'
    print('PASS: Five-minute buffer, structured late errors, creator-enabled retry, idempotency, tree and explicit Connect renewal',flush=True)

print('===== ISOLATED V7 INTEGRATION PASSED =====', flush=True)
