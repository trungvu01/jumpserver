"""Creator-bound temporary grants. No generated row is valid on its own.

Approval is opt-in on isolated candidate deployments until runtime acceptance.
"""
from datetime import timedelta
import os

from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError

from accounts.const import AliasAccount
from accounts.models import Account
from assets.const import Protocol as ProtocolConst
from assets.models import Asset
from orgs.utils import tmp_to_org
from perms.const import ActionChoices
from perms.models import AssetPermission
from perms.models.asset_access_request import AssetAccessRequest
from users.models import User


def approval_enabled():
    # Fail closed unless the candidate environment explicitly enables grants.
    return os.environ.get('PAM_V7_ENABLE_APPROVAL') == '1'


def merge_elevation_accounts(base_accounts, combined_accounts, grants, records, asset_id):
    """Only add actions to the exact approved Account UUID, never to aliases.

    Native resolution applies exclusions; the final overlay binds the delta
    to the request identity and caps its usable token lifetime.
    """
    base = {account.pk: account for account in base_accounts}
    by_grant = {grant.pk: grant for grant in grants}
    targets = {}
    for record in records:
        grant = by_grant.get(record.granted_authorization_id)
        if grant is None or grant.elevation_request_id != record.pk:
            continue
        targets.setdefault(record.account_id, []).append((record, grant))

    for account in combined_accounts:
        candidates = [
            (record, grant) for record, grant in targets.get(account.pk, [])
            if account.username == record.account_username
            and str(account.asset_id) == str(asset_id)
        ]
        if not candidates:
            continue
        existing = base.get(account.pk)
        existing_actions = int(existing.actions) if existing is not None else 0
        delta = 0
        deadlines = []
        for record, grant in candidates:
            contribution = int(account.actions) & int(record.actions) & ~existing_actions
            if contribution:
                delta |= contribution
                deadlines.append(grant.date_expired)
        if not delta or not ((existing_actions | delta) & ActionChoices.connect):
            continue
        account.actions = existing_actions | delta
        # The native resolver uses the latest expiry of all authorizations.
        # An elevated token must not inherit a later base deadline.
        account.date_expired = min([account.date_expired, *deadlines] +
                                   ([existing.date_expired] if existing is not None else []))
        base[account.pk] = account

    return sorted(base.values(), key=lambda account: (account.username.startswith('@'), account.username))


def grant_matches_record(grant, record):
    """Verify that mutable native grant fields did not broaden the snapshot."""
    return (
        grant.pk == record.granted_authorization_id
        and grant.elevation_request_id == record.pk
        and str(grant.org_id) == str(record.org_id)
        and grant.creator_user_id == record.approver_user_id == record.decided_by_id
        and not grant.from_ticket
        and grant.accounts == [record.account_username]
        and grant.protocols == [record.protocol]
        and grant.actions == record.actions
        and record.decided_at is not None
        and grant.date_start >= record.decided_at
        and grant.date_expired <= record.decided_at + timedelta(minutes=record.duration_minutes)
        and set(grant.users.values_list('pk', flat=True)) == {record.requester_id}
        and set(grant.assets.values_list('pk', flat=True)) == {record.asset_id}
        and not grant.user_groups.exists()
        and not grant.nodes.exists()
    )


def account_matches_record(asset, record):
    """Native Autho uses username aliases; refuse changed/ambiguous identities."""
    from .asset_elevation import supported_actions

    username = record.account_username
    if not username or username.startswith(('@', '!', '%', 'jms_', 'js_')):
        return False
    if not record.actions or record.actions & ~supported_actions(record.protocol):
        return False
    if not asset.protocols.filter(name=record.protocol).exists():
        return False
    allowed_secrets = ProtocolConst.protocol_secret_types().get(record.protocol, [])
    direct = Account.objects.filter(org_id=asset.org_id, asset_id=asset.pk, username=username)
    account = direct.filter(pk=record.account_id, is_active=True, secret_type__in=allowed_secrets).first()
    if account is None:
        return False
    # Include inactive direct accounts and active inherited accounts. Never
    # create or resolve a username grant that could match another identity.
    identities = set(direct.values_list('pk', flat=True))
    identities.update(asset.all_valid_accounts.filter(username=username).values_list('pk', flat=True))
    return identities == {account.pk}


def base_connect_available(user, asset, permissions, protocol, username):
    """A non-Connect elevation cannot depend on another temporary elevation."""
    from .asset_perm import PermAssetDetailUtil
    matching = [perm for perm in permissions
                if protocol in perm.protocols or 'all' in perm.protocols]
    masks, _ = PermAssetDetailUtil.parse_alias_action_date_expire(matching, asset)
    actions = masks.get(username, 0)
    if username == user.username:
        actions |= masks.get(AliasAccount.USER, 0)
    return bool(actions & ActionChoices.connect)


def valid_grants_for_user_asset(user, asset_or_id, base_permissions, *, protocol=None):
    """Only called after native user/group/asset/node permission resolution.

    Never call AssetPermissionUtil from here: it would recurse. The regular
    permission queryset is the source of truth. A grant cannot be a source.
    """
    empty = AssetPermission.objects.none()
    if not user or not user.is_valid or user.is_service_account:
        return empty
    asset_id = getattr(asset_or_id, 'pk', asset_or_id)
    # Explicit candidate check avoids additional asset/account work for users
    # without approved grants. All joins below remain scoped to the target org.
    records = AssetAccessRequest.objects.filter(
        requester_id=user.pk, asset_id=asset_id,
        status=AssetAccessRequest.Status.APPROVED,
        revoked_at__isnull=True,
        source_authorization_id__isnull=False,
        granted_authorization_id__isnull=False,
    )
    if protocol is not None:
        records = records.filter(protocol=protocol)
    if not records.exists():
        return empty
    asset = Asset.objects.filter(pk=asset_id, is_active=True).first()
    if asset is None or not user.orgs.filter(pk=asset.org_id).exists():
        return empty
    from .asset_elevation import is_requester, source_allows_account
    with tmp_to_org(asset.org_id):
        if not is_requester(user, asset.org_id):
            return empty
        sources = {source.pk: source for source in base_permissions.filter(
            org_id=asset.org_id, from_ticket=False, elevation_request_id__isnull=True,
        )}
        records = list(records.filter(org_id=asset.org_id, source_authorization_id__in=sources))
        now = timezone.now()
        grants = AssetPermission.objects.filter(
            org_id=asset.org_id, pk__in=[record.granted_authorization_id for record in records],
            is_active=True, date_start__lt=now, date_expired__gt=now,
        )
        by_id = {grant.pk: grant for grant in grants}
        candidates = {}
        for record in records:
            source = sources[record.source_authorization_id]
            grant = by_id.get(record.granted_authorization_id)
            if (grant is not None and source.creator_user_id == record.approver_user_id
                    and source_allows_account(source, user, record.account_username)
                    and grant.date_expired <= source.date_expired
                    and grant_matches_record(grant, record) and account_matches_record(asset, record)):
                candidates[grant.pk] = (record, grant)
        valid_ids = []
        for record, grant in candidates.values():
            if record.actions & ActionChoices.connect:
                valid_ids.append(grant.pk)
                continue
            if record.connect_grant_id is not None:
                pair = candidates.get(record.connect_grant_id)
                if pair is None:
                    continue
                connector, connect_grant = pair
                if (not connector.actions & ActionChoices.connect
                        or connector.account_id != record.account_id
                        or connector.protocol != record.protocol
                        or connector.account_username != record.account_username
                        or connector.decided_at > record.decided_at
                        or connect_grant.date_expired < grant.date_expired):
                    continue
                # Native exclusion still applies to the temporary Connect.
                if not base_connect_available(user, asset, [*base_permissions, connect_grant],
                                              record.protocol, record.account_username):
                    continue
                valid_ids.append(grant.pk)
            elif base_connect_available(user, asset, sources.values(), record.protocol, record.account_username):
                valid_ids.append(grant.pk)
        return AssetPermission.objects.filter(
            org_id=asset.org_id, pk__in=valid_ids,
            is_active=True, date_start__lt=now, date_expired__gt=now,
        )


def approve_request(request_id, reviewer, org_id, *, reason=""):
    """Atomic grant creation; only call from an authorized review workflow.

    Reject stale requests instead of silently changing their approved mask.
    The source, account and asset are checked again at use time as well.
    """
    from .asset_elevation import is_requester, valid_additional_actions
    from .asset_elevation_review import eligible_creator, scope_for

    with tmp_to_org(org_id), transaction.atomic():
        if not eligible_creator(reviewer, org_id):
            raise PermissionDenied()
        record = AssetAccessRequest.objects.select_for_update().filter(
            pk=request_id, org_id=org_id, approver_user_id=reviewer.pk,
            source_authorization_id__isnull=False,
        ).exclude(requester_id=reviewer.pk).first()
        if record is None:
            raise NotFound()
        if record.status != AssetAccessRequest.Status.PENDING or record.granted_authorization_id:
            raise ValidationError('Request is no longer pending.')
        requester = User.objects.filter(pk=record.requester_id).first()
        if requester is None or not is_requester(requester, org_id):
            raise ValidationError('Requester is unavailable.')
        asset = Asset.objects.select_for_update().filter(pk=record.asset_id, org_id=org_id, is_active=True).first()
        if asset is None:
            raise ValidationError('Asset is unavailable.')
        source = AssetPermission.objects.select_for_update().filter(
            pk=record.source_authorization_id, org_id=org_id, creator_user_id=reviewer.pk,
            from_ticket=False, elevation_request_id__isnull=True,
        ).valid().first()
        if source is None:
            raise ValidationError('Source authorization is unavailable.')
        account = Account.objects.select_for_update().filter(
            pk=record.account_id, org_id=org_id, asset_id=asset.pk, is_active=True,
        ).first()
        if account is None or not account_matches_record(asset, record):
            raise ValidationError('Account or protocol changed.')
        scope = scope_for(requester, org_id)
        if source.pk not in {item.pk for item in scope.get_source_permissions(asset.pk)}:
            raise ValidationError('Source authorization no longer covers this requester and asset.')
        option = next((item for item in scope.get_account_protocol_scopes(asset.pk)
                       if item['account_id'] == str(record.account_id)
                       and item['account_username'] == record.account_username
                       and item['protocol'] == record.protocol
                       and item['source_authorization_id'] == str(source.pk)), None)
        from .asset_elevation_retry import connect_window, duration_error, retry_delta_valid
        if record.parent_request_id:
            parent = AssetAccessRequest.objects.filter(
                pk=record.parent_request_id, org_id=org_id, requester_id=record.requester_id,
                approver_user_id=record.approver_user_id, asset_id=record.asset_id,
                account_id=record.account_id, account_username=record.account_username,
                protocol=record.protocol, source_authorization_id=record.source_authorization_id,
                status=AssetAccessRequest.Status.REJECTED, rerequest_allowed=True,
                parent_request_id__isnull=True, duration_minutes=record.duration_minutes,
            ).first()
            if (parent is None or record.actions != (parent.actions | ActionChoices.connect)
                    or option is None or not retry_delta_valid(record.protocol, option['current_actions'], record.actions, option)):
                raise ValidationError('Retry permissions changed; submit a normal new request.')
        else:
            remaining = connect_window(record, option)
            if remaining is not None:
                raise duration_error('connect_window', remaining)
            if (option is None or not valid_additional_actions(record.protocol, option['current_actions'], record.actions)
                    or record.actions & ~option['requestable_actions']):
                raise ValidationError('Requested permissions changed; submit a new request.')
        now = timezone.now()
        expires = now + timedelta(minutes=record.duration_minutes)
        if not record.duration_minutes or expires > source.date_expired:
            raise duration_error('source_window', (source.date_expired - now).total_seconds() // 60)
        dependency_id = option['connect_grant_id']
        # Bind to the verified dependency at approval, not a stale form snapshot.
        record.connect_grant_id = None
        if dependency_id is not None and not record.actions & ActionChoices.connect:
            # Generated grants are deliberately excluded by .valid().
            # Lock the exact temporary Connect grant instead.
            connector = AssetPermission.objects.select_for_update().filter(
                pk=dependency_id,
                org_id=org_id,
                elevation_request_id__isnull=False,
                is_active=True,
                date_start__lt=now,
                date_expired__gt=now,
            ).first()

            # Revalidate the dependency after acquiring its row lock.
            if connector is not None:
                from .asset_perm import PermAssetDetailUtil

                resolver = PermAssetDetailUtil(requester, asset)
                dependency_valid = valid_grants_for_user_asset(
                    requester,
                    asset,
                    resolver.user_asset_perms,
                    protocol=record.protocol,
                ).filter(pk=connector.pk).exists()

                if not dependency_valid:
                    connector = None

            if (connector is None or expires > connector.date_expired
                    or record.duration_minutes > option['connect_max_duration_minutes']):
                raise duration_error('connect_window', 0 if connector is None else (connector.date_expired - now).total_seconds() // 60)
            record.connect_grant_id = connector.pk
        grant = AssetPermission.objects.create(
            name=f'Asset request {record.pk}',
            org_id=org_id, creator_user_id=reviewer.pk, elevation_request_id=record.pk,
            accounts=[record.account_username], protocols=[record.protocol], actions=record.actions,
            date_start=now, date_expired=expires, is_active=True, from_ticket=False,
            comment=f'Additional authorization for request {record.pk}',
            created_by=reviewer.name[:30],
        )
        grant.users.add(requester)
        grant.assets.add(asset)
        record.status = AssetAccessRequest.Status.APPROVED
        record.decided_by_id = reviewer.pk
        record.decided_at = now
        record.granted_authorization_id = grant.pk
        record.decision_reason = reason
        record.save(update_fields=['status', 'decided_by_id', 'decided_at',
                                   'granted_authorization_id', 'connect_grant_id', 'decision_reason', 'date_updated'])
        return record
