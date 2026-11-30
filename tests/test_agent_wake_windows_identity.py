"""Exercise Windows owner identity with an injected read-only API."""

import unittest
from unittest.mock import MagicMock, Mock, patch

from agent_homelab import agent_wake_windows_identity as identity
from agent_homelab.agent_wake_reader import run_windows_snapshot_owner

OWNER_SID = "S-1-5-21-100-200-300-4001"
SESSION = 7


class WindowsIdentityTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock(
            spec=[
                "active_console_session",
                "current_process_token",
                "token_sid",
                "token_is_elevated",
                "token_elevation_type",
                "token_session",
                "current_process_session",
            ]
        )
        self.token = object()
        self.token_scope = MagicMock()
        self.token_scope.__enter__.return_value = self.token
        self.token_scope.__exit__.return_value = False
        self.api.current_process_token.return_value = self.token_scope
        self.api.active_console_session.return_value = SESSION
        self.api.token_sid.return_value = OWNER_SID
        self.api.token_is_elevated.return_value = False
        self.api.token_elevation_type.return_value = 3
        self.api.token_session.return_value = SESSION
        self.api.current_process_session.return_value = SESSION

    def verify(self):
        return identity.verify_windows_owner(OWNER_SID, api=self.api)

    def test_limited_and_non_elevated_default_tokens_can_match(self):
        self.assertIs(self.verify(), True)
        self.api.current_process_token.assert_called_once_with()
        for method in ("token_sid", "token_is_elevated", "token_elevation_type", "token_session"):
            getattr(self.api, method).assert_called_once_with(self.token)
        self.token_scope.__exit__.assert_called_once_with(None, None, None)
        self.assertEqual(self.api.active_console_session.call_count, 2)
        self.api.token_elevation_type.return_value = 1
        self.assertIs(self.verify(), True)
        self.assertEqual(self.api.current_process_token.call_count, 2)

    def test_wrong_or_elevated_token_fails_closed(self):
        for method, value in (
            ("token_sid", "S-1-5-21-100-200-300-4999"),
            ("token_is_elevated", True),
            ("token_elevation_type", 2),
        ):
            with self.subTest(method=method), patch.object(self.api, method, return_value=value):
                self.assertIs(self.verify(), False)

    def test_incomplete_or_unrecognized_values_fail_closed(self):
        for method, value in (
            ("token_sid", None),
            ("token_is_elevated", None),
            ("token_is_elevated", 0),
            ("token_elevation_type", None),
            ("token_elevation_type", True),
            ("token_elevation_type", 8),
            ("token_session", None),
            ("current_process_session", None),
            ("active_console_session", None),
            ("active_console_session", 0xFFFFFFFF),
        ):
            with self.subTest(method=method, value=value), patch.object(self.api, method, return_value=value):
                self.assertIs(self.verify(), False)

    def test_process_and_token_both_have_to_match_the_console(self):
        for method in ("token_session", "current_process_session"):
            with self.subTest(method=method), patch.object(self.api, method, return_value=SESSION + 1):
                self.assertIs(self.verify(), False)

    def test_console_switch_and_detach_during_check_fail_closed(self):
        for session_after in (SESSION + 1, 0xFFFFFFFF):
            with self.subTest(session_after=session_after):
                self.api.active_console_session.side_effect = (SESSION, session_after)
                self.assertIs(self.verify(), False)

    def test_identity_is_read_again_on_each_check(self):
        self.assertIs(self.verify(), True)
        self.api.token_sid.return_value = "S-1-5-21-100-200-300-4999"
        self.assertIs(self.verify(), False)
        self.assertEqual(self.api.current_process_token.call_count, 2)

    def test_each_query_failure_refuses(self):
        for method in (
            "active_console_session",
            "current_process_token",
            "token_sid",
            "token_is_elevated",
            "token_elevation_type",
            "token_session",
            "current_process_session",
        ):
            with self.subTest(method=method), patch.object(self.api, method, side_effect=OSError("query failed")):
                self.assertIs(self.verify(), False)
        self.api.active_console_session.side_effect = (SESSION, OSError("second console query failed"))
        self.assertIs(self.verify(), False)

    def test_token_access_and_cleanup_failures_refuse(self):
        with patch.object(self.token_scope.__enter__, "side_effect", OSError("token query access failed")):
            self.assertIs(self.verify(), False)
        with patch.object(self.token_scope.__exit__, "side_effect", OSError("token close failed")):
            self.assertIs(self.verify(), False)

    def test_token_handle_closes_after_failed_field_query(self):
        self.api.token_sid.side_effect = OSError("SID read failed")
        self.assertIs(self.verify(), False)
        self.token_scope.__exit__.assert_called_once()

    def test_non_windows_default_refuses_without_loading_windows_apis(self):
        with patch.object(identity.sys, "platform", "linux"):
            self.assertIs(identity.verify_windows_owner(OWNER_SID), False)

    def test_existing_owner_callback_refuses_a_mismatched_session(self):
        self.api.current_process_session.return_value = SESSION + 1
        with (
            patch("agent_homelab.agent_wake_reader.windows_keep_awake") as owner,
            self.assertRaises(PermissionError),
        ):
            run_windows_snapshot_owner(
                "unused",
                verify_limited_user=self.verify,
                read_clock=Mock(),
                read_bastion_entries=Mock(),
                polls=(),
            )
        owner.assert_not_called()
