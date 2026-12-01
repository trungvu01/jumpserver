from django.test import SimpleTestCase

from perms.utils.asset_elevation import (
    CONNECT, UPLOAD, DOWNLOAD, COPY, PASTE, DELETE, SHARE,
    supported_actions, additional_actions, valid_additional_actions,
)


class AssetElevationMaskTests(SimpleTestCase):
    def test_protocol_capabilities(self):
        self.assertEqual(supported_actions('ssh'), CONNECT | SHARE)
        self.assertEqual(supported_actions('sftp'), CONNECT | UPLOAD | DOWNLOAD | DELETE)
        self.assertEqual(supported_actions('rdp'), CONNECT | UPLOAD | DOWNLOAD | COPY | PASTE)
        self.assertEqual(supported_actions('vnc'), CONNECT | COPY | PASTE)
        self.assertEqual(supported_actions('unknown'), 0)

    def test_existing_rights_cannot_be_requested_again(self):
        self.assertEqual(additional_actions('rdp', CONNECT | COPY), UPLOAD | DOWNLOAD | PASTE)
        self.assertFalse(valid_additional_actions('rdp', CONNECT, CONNECT))
        self.assertTrue(valid_additional_actions('rdp', CONNECT, COPY | PASTE))

    def test_view_only_connect_dependency(self):
        self.assertFalse(valid_additional_actions('rdp', 0, COPY))
        self.assertTrue(valid_additional_actions('rdp', 0, CONNECT | COPY))
        self.assertTrue(valid_additional_actions('ssh', 0, CONNECT))

    def test_invalid_bits(self):
        for value in (0, -1, True, 128, DELETE):
            self.assertFalse(valid_additional_actions('rdp', CONNECT, value))
        self.assertFalse(valid_additional_actions('ssh', CONNECT, UPLOAD))

    def test_web_share_capability(self):
        self.assertTrue(valid_additional_actions('ssh', CONNECT, SHARE))
        self.assertFalse(valid_additional_actions('rdp', CONNECT, SHARE))
        self.assertTrue(valid_additional_actions('ssh', CONNECT, SHARE, allow_web_share=True))
        self.assertFalse(valid_additional_actions('sftp', CONNECT, SHARE, allow_web_share=True))
