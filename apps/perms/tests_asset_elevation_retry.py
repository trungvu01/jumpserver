from types import SimpleNamespace
from django.test import SimpleTestCase
from perms.utils.asset_elevation_retry import advertised_duration, connect_window, retry_delta_valid


class RetryTimingTests(SimpleTestCase):
    def test_buffer_and_source_limit(self):
        self.assertEqual(advertised_duration(100, 29), 24)
        self.assertEqual(advertised_duration(10, 29), 10)
        self.assertEqual(advertised_duration(100, 4), 0)
        self.assertEqual(advertised_duration(100, None), 100)

    def test_time_window_classification(self):
        record = SimpleNamespace(actions=2, duration_minutes=20)
        option = dict(current_actions=1, eligible_actions=38, connect_max_duration_minutes=19, connect_grant_id='grant')
        self.assertEqual(connect_window(record, option), 19)
        self.assertIsNone(connect_window(record, dict(option, connect_max_duration_minutes=20)))
        self.assertEqual(connect_window(record, dict(option, current_actions=0, eligible_actions=39)), 0)
        self.assertIsNone(connect_window(record, dict(option, eligible_actions=0)))

    def test_retry_requires_connect_and_missing_action(self):
        option = dict(eligible_actions=38, connect_grant_id='grant')
        self.assertTrue(retry_delta_valid('sftp', 1, 3, option))
        self.assertFalse(retry_delta_valid('sftp', 1, 3, dict(option, connect_grant_id=None)))
        self.assertFalse(retry_delta_valid('sftp', 3, 3, option))
        self.assertFalse(retry_delta_valid('sftp', 1, 1, option))
        self.assertFalse(retry_delta_valid('ssh', 1, 3, option))
        self.assertTrue(retry_delta_valid('sftp', 0, 3, dict(option, eligible_actions=39, connect_grant_id=None)))
