from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import SimpleTestCase

from perms.const import ActionChoices
from perms.utils.asset_elevation_grant import base_connect_available


class ElevationProtocolIsolationTests(SimpleTestCase):
    def test_connect_must_be_from_same_protocol(self):
        user = SimpleNamespace(username='operator')
        asset = Mock()
        perms = [SimpleNamespace(accounts=['operator'], actions=ActionChoices.connect,
                                 protocols=['ssh'], date_expired=None)]
        self.assertTrue(base_connect_available(user, asset, perms, 'ssh', 'operator'))
        self.assertFalse(base_connect_available(user, asset, perms, 'sftp', 'operator'))

    def test_native_exclusion_still_applies(self):
        user = SimpleNamespace(username='operator')
        asset = Mock()
        perms = [
            SimpleNamespace(accounts=['operator'], actions=ActionChoices.connect,
                            protocols=['all'], date_expired=None),
            SimpleNamespace(accounts=['!operator'], actions=ActionChoices.connect,
                            protocols=['sftp'], date_expired=None),
        ]
        self.assertFalse(base_connect_available(user, asset, perms, 'sftp', 'operator'))
        self.assertTrue(base_connect_available(user, asset, perms, 'ssh', 'operator'))

    def test_no_base_connect(self):
        self.assertFalse(base_connect_available(SimpleNamespace(username='operator'),
                                               Mock(), [], 'rdp', 'operator'))

    def test_protocol_less_resolver_does_not_load_elevation(self):
        from perms.utils.asset_perm import PermAssetDetailUtil
        util = PermAssetDetailUtil(SimpleNamespace(username='operator'), 'asset')
        util.asset = Mock(org_id='org')
        util.user_asset_perms = []
        with patch.object(util, 'get_permed_accounts_from_perms', return_value=[]), \
                patch('tickets.plugins.file_transfer.permissions.add_transfer_actions', return_value=[]), \
                patch('perms.utils.asset_elevation_grant.valid_grants_for_user_asset') as grants:
            self.assertEqual(util.get_permed_accounts_for_user(), [])
            grants.assert_not_called()

    def test_protocol_specific_resolver_passes_exact_protocol(self):
        from contextlib import nullcontext
        from perms.utils.asset_perm import PermAssetDetailUtil
        util = PermAssetDetailUtil(SimpleNamespace(username='operator'), 'asset')
        util.asset = Mock(org_id='org')
        util.user_asset_perms = []
        with patch.object(util, 'get_permed_accounts_from_perms', return_value=[]), \
                patch('tickets.plugins.file_transfer.permissions.add_transfer_actions', return_value=[]), \
                patch('perms.utils.asset_perm.tmp_to_org', return_value=nullcontext()), \
                patch('perms.utils.asset_elevation_grant.valid_grants_for_user_asset', return_value=[]) as grants:
            self.assertEqual(util.get_permed_accounts_for_user(protocol='sftp'), [])
            grants.assert_called_once_with(util.user, util.asset, util.user_asset_perms, protocol='sftp')
