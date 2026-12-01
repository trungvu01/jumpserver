from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from django.test import SimpleTestCase
from django.utils import timezone

from perms.const import ActionChoices
from perms.utils.asset_elevation_grant import grant_matches_record


class ElevationGrantSnapshotTests(SimpleTestCase):
    def setUp(self):
        now = timezone.now()
        self.record = SimpleNamespace(
            pk=uuid4(), granted_authorization_id=uuid4(), org_id=uuid4(),
            approver_user_id=uuid4(), requester_id=uuid4(), asset_id=uuid4(),
            account_username='ubuntu', protocol='sftp', actions=int(ActionChoices.upload),
            decided_at=now, duration_minutes=60,
        )
        self.record.decided_by_id = self.record.approver_user_id
        self.grant = SimpleNamespace(
            pk=self.record.granted_authorization_id, elevation_request_id=self.record.pk,
            org_id=str(self.record.org_id), creator_user_id=self.record.approver_user_id,
            from_ticket=False, accounts=['ubuntu'], protocols=['sftp'], actions=self.record.actions,
            date_start=now, date_expired=now + timedelta(minutes=60),
            users=Mock(), assets=Mock(), user_groups=Mock(), nodes=Mock(),
        )
        self.grant.users.values_list.return_value = [self.record.requester_id]
        self.grant.assets.values_list.return_value = [self.record.asset_id]
        self.grant.user_groups.exists.return_value = False
        self.grant.nodes.exists.return_value = False

    def test_exact_snapshot(self):
        self.assertTrue(grant_matches_record(self.grant, self.record))

    def test_reject_broadened_scope(self):
        for field, value in (
            ('accounts', ['@ALL']), ('accounts', ['root']), ('protocols', ['all']),
            ('actions', int(ActionChoices.connect | ActionChoices.upload)),
            ('creator_user_id', uuid4()), ('elevation_request_id', None),
            ('date_expired', self.record.decided_at + timedelta(minutes=61)),
            ('from_ticket', True), ('org_id', str(uuid4())),
        ):
            with self.subTest(field=field, value=value):
                old = getattr(self.grant, field)
                setattr(self.grant, field, value)
                self.assertFalse(grant_matches_record(self.grant, self.record))
                setattr(self.grant, field, old)

    def test_reject_extra_user_or_asset_or_group_or_node(self):
        self.grant.users.values_list.return_value.append(uuid4())
        self.assertFalse(grant_matches_record(self.grant, self.record))
        self.grant.users.values_list.return_value = [self.record.requester_id]
        self.grant.assets.values_list.return_value.append(uuid4())
        self.assertFalse(grant_matches_record(self.grant, self.record))
        self.grant.assets.values_list.return_value = [self.record.asset_id]
        self.grant.user_groups.exists.return_value = True
        self.assertFalse(grant_matches_record(self.grant, self.record))
        self.grant.user_groups.exists.return_value = False
        self.grant.nodes.exists.return_value = True
        self.assertFalse(grant_matches_record(self.grant, self.record))
