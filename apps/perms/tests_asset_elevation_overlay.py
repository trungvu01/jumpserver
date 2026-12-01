from datetime import timedelta
from types import SimpleNamespace as Obj
from django.test import SimpleTestCase
from django.utils import timezone
from perms.utils.asset_elevation_grant import merge_elevation_accounts


class ElevationAccountOverlayTests(SimpleTestCase):
    def setUp(self):
        self.now = timezone.now()
        self.long = self.now + timedelta(hours=2)
        self.short = self.now + timedelta(minutes=10)
        self.grant = Obj(pk='grant', elevation_request_id='request', date_expired=self.short)
        self.record = Obj(pk='request', granted_authorization_id='grant',
                          account_id='approved', account_username='alice', actions=2)

    def account(self, pk, actions, username='alice', asset_id='asset'):
        return Obj(pk=pk, username=username, actions=actions,
                   asset_id=asset_id, date_expired=self.long)

    def test_exact_account_and_deadline(self):
        base = self.account('approved', 1)
        candidate = self.account('approved', 7)
        duplicate = self.account('other', 3)
        rows = merge_elevation_accounts([base], [candidate, duplicate],
                                        [self.grant], [self.record], 'asset')
        self.assertEqual([(a.pk, a.actions, a.date_expired) for a in rows],
                         [('approved', 3, self.short)])

    def test_no_extra_action_no_earlier_expiry(self):
        base = self.account('approved', 3)
        rows = merge_elevation_accounts([base], [self.account('approved', 3)],
                                        [self.grant], [self.record], 'asset')
        self.assertEqual(rows[0].date_expired, self.long)

    def test_wrong_asset_and_wrong_account_name(self):
        for candidate in (self.account('approved', 3, asset_id='other'),
                          self.account('approved', 3, username='bob')):
            self.assertEqual(merge_elevation_accounts([], [candidate], [self.grant],
                                                      [self.record], 'asset'), [])
