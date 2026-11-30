"""Fixture coverage for the Windows snapshot owner and local bastion reads."""

import json
import tempfile
import unittest
from pathlib import Path
from threading import get_ident
from unittest.mock import Mock, patch

from agent_homelab import agent_wake as wake
from agent_homelab.agent_wake_reader import observe_windows_snapshot, run_windows_snapshot_owner
from agent_homelab.agent_wake_veto import read_bastion_entries

C1_BUSY = b'{"at":1000,"seq":42,"reasons":["turn"],"busy":true}\n'


class WakeReaderTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.snapshot = self.root / "state.json"
        self.snapshot.write_bytes(C1_BUSY)
        self.config = self.root / ".config/agent-wake"
        self.state = self.root / ".local/state"
        self.marker = self.state / "agent-wake/sleep-intended"
        self.lock = self.state / "maintenance/lock.json"
        for directory in (self.config, self.marker.parent, self.lock.parent):
            directory.mkdir(parents=True)

    def observe(self, *, read_clock=lambda: 1001, read_entries=None):
        return observe_windows_snapshot(
            self.snapshot,
            read_clock=read_clock,
            read_bastion_entries=read_entries or (lambda: read_bastion_entries(self.root)),
        )

    def test_qualified_busy_file_at_freshness_limit_requires_all_vetoes_clear(self):
        snapshot = json.loads(C1_BUSY)
        self.assertEqual(self.observe(read_clock=lambda: 1300), (1300, snapshot, False))
        self.marker.write_text('{"generation":"marker-1","at":1000}')
        self.assertEqual(self.observe(), (1001, snapshot, True))
        self.marker.unlink()
        self.lock.touch()
        self.assertEqual(self.observe(), (1001, snapshot, True))
        self.lock.unlink()
        (self.config / "DISABLE").touch()
        self.assertEqual(self.observe(), (1001, snapshot, True))

    def test_invalid_snapshot_is_unknown_without_reading_bastion(self):
        read_entries = Mock()
        for content in (
            b"null\n",
            b"{",
            b"\xff",
            C1_BUSY.replace(b'"seq":42', b'"seq":42,"seq":42'),
            C1_BUSY.replace(b'"turn"', b'"unknown reason"'),
            C1_BUSY + b" " * 4096,
            C1_BUSY.replace(b'"at":1000', b'"at":1002'),
            C1_BUSY.replace(b'"at":1000', b'"at":700'),
        ):
            with self.subTest(content=content[:80]):
                self.snapshot.write_bytes(content)
                self.assertEqual(self.observe(read_entries=read_entries)[1:], (None, None))
        self.snapshot.unlink()
        self.assertEqual(self.observe(read_entries=read_entries), (None, None, None))
        read_entries.assert_not_called()

    def test_expiry_during_veto_read_and_clock_or_transport_errors_are_unknown(self):
        clock = Mock(side_effect=(1300, 1301))
        self.assertEqual(self.observe(read_clock=clock), (1301, None, None))
        clock = Mock(side_effect=(1300, OSError("clock unavailable")))
        self.assertEqual(self.observe(read_clock=clock), (None, None, None))
        self.assertEqual(self.observe(read_entries=Mock(side_effect=TimeoutError)), (None, None, None))

    def test_unknown_veto_is_never_a_clear_marker(self):
        snapshot = json.loads(C1_BUSY)
        for payload in (b"null", b"{", b'{"at":1000,"at":1000,"generation":"one"}'):
            with self.subTest(payload=payload):
                self.marker.write_bytes(payload)
                self.assertIsNone(self.observe()[2])
        self.marker.write_text('{"generation":"future","at":1002}')
        self.assertEqual(self.observe(), (1001, snapshot, None))
        self.marker.unlink()
        self.marker.symlink_to(self.snapshot)
        self.assertIsNone(self.observe()[2])
        self.marker.unlink()
        self.lock.parent.rmdir()
        self.assertIsNone(self.observe()[2])
        self.lock.parent.symlink_to(self.marker.parent, target_is_directory=True)
        self.assertIsNone(self.observe()[2])
        self.lock.parent.unlink()
        self.lock.parent.mkdir()
        self.lock.parent.chmod(0o777)
        self.assertIsNone(self.observe()[2])

    def test_unqualified_windows_owner_never_enters_the_power_adapter(self):
        for limited in (None, False, 1):
            with (
                self.subTest(limited=limited),
                patch("agent_homelab.agent_wake_reader.windows_keep_awake") as owner,
                self.assertRaises(PermissionError),
            ):
                run_windows_snapshot_owner(
                    self.snapshot,
                    verify_limited_user=lambda value=limited: value,
                    read_clock=Mock(),
                    read_bastion_entries=Mock(),
                    polls=(),
                )
            owner.assert_not_called()

    def test_windows_owner_releases_for_new_veto_and_idle_without_reacquiring(self):
        flags = []
        owner_thread = get_ident()

        def set_state(state):
            self.assertEqual(get_ident(), owner_thread)
            flags.append(state)
            return 1

        def polls():
            yield
            self.marker.write_text('{"generation":"sleep","at":1000}')
            yield
            self.marker.unlink()
            self.snapshot.write_bytes(b'{"at":1000,"seq":43,"reasons":[],"busy":false}\n')
            yield

        with patch(
            "agent_homelab.agent_wake_reader.windows_keep_awake", lambda states: wake.keep_awake(states, set_state)
        ):
            run_windows_snapshot_owner(
                self.snapshot,
                verify_limited_user=lambda: True,
                read_clock=lambda: 1001,
                read_bastion_entries=lambda: read_bastion_entries(self.root),
                polls=polls(),
            )
        self.assertEqual(flags, [wake.ES_CONTINUOUS | wake.ES_SYSTEM_REQUIRED, wake.ES_CONTINUOUS])
