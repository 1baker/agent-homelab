"""Exercise the task-facing Windows busy hold with disposable inputs."""

import tempfile
import unittest
from pathlib import Path
from threading import Event, get_ident
from unittest.mock import patch

from agent_homelab import agent_wake, agent_wake_reader, agent_wake_windows_entry, agent_wake_wsl_transport


class WindowsBusyEntryTests(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.snapshot = home / "state.json"
        self.snapshot.write_bytes(b'{"at":1000,"seq":1,"reasons":["turn"],"busy":true}\n')
        self.owner = self.enterContext(
            patch.object(agent_wake_windows_entry, "verify_windows_owner", return_value=True)
        )
        self.transport = self.enterContext(
            patch.object(
                agent_wake_wsl_transport,
                "_launch_once",
                return_value=b'{"disabled":false,"sleep_intended":null,"lock_present":false}\n',
            )
        )
        self.power_calls = []
        self.released = Event()
        self.enterContext(patch.object(agent_wake_reader, "windows_keep_awake", self.run_fake_power))

    def run_fake_power(self, observations):
        def set_state(flags):
            self.power_calls.append((get_ident(), flags))
            if flags == agent_wake.ES_CONTINUOUS:
                self.released.set()
            return 1

        agent_wake.keep_awake(observations, set_state)

    def run_entry(self, polls, *, verify_route=lambda: True, read_clock=lambda: 1001):
        agent_wake_windows_entry.run_windows_busy_worker(
            self.snapshot,
            expected_sid="S-1-5-21-100",
            wsl_executable=r"C:\Windows\System32\wsl.exe",
            distribution="Fixture",
            linux_user="fixture_user",
            bastion_alias="fixture.invalid",
            remote_reader="/opt/example/read-veto",
            verify_limited_route=verify_route,
            read_clock=read_clock,
            polls=polls,
        )

    def test_busy_holds_then_idle_releases_on_the_task_thread(self):
        def polls():
            yield
            self.assertEqual(self.power_calls[0][1], 0x80000001)
            self.snapshot.write_bytes(b'{"at":1001,"seq":2,"reasons":[],"busy":false}\n')
            yield

        self.run_entry(polls())
        owner_thread = get_ident()
        self.assertEqual(self.power_calls, [(owner_thread, 0x80000001), (owner_thread, 0x80000000)])
        self.owner.assert_called_with("S-1-5-21-100")
        self.transport.assert_called_once()

    def test_worker_exit_releases_an_active_hold(self):
        self.run_entry(iter([None]))
        self.assertEqual([flags for _, flags in self.power_calls], [0x80000001, 0x80000000])

    def test_exceptional_worker_exit_releases_an_active_hold(self):
        def polls():
            yield
            raise RuntimeError("fixture poll failed")

        with self.assertRaisesRegex(RuntimeError, "fixture poll failed"):
            self.run_entry(polls())
        self.assertEqual([flags for _, flags in self.power_calls], [0x80000001, 0x80000000])

    def test_blocked_poll_expires_hold_without_rearming_on_the_same_snapshot(self):
        def polls():
            yield
            self.assertTrue(self.released.wait(4), "the stalled reader prolonged the hold")
            yield

        self.run_entry(polls(), read_clock=lambda: 1300)
        owner_thread = get_ident()
        self.assertEqual(self.power_calls, [(owner_thread, 0x80000001), (owner_thread, 0x80000000)])

    def test_wrong_owner_refuses_to_start(self):
        self.owner.return_value = False
        with self.assertRaises(PermissionError):
            self.run_entry(iter([None]))
        self.transport.assert_not_called()
        self.assertEqual(self.power_calls, [])

    def test_lost_console_ownership_releases_without_another_bastion_read(self):
        def polls():
            yield
            self.owner.return_value = False
            yield

        self.run_entry(polls())
        self.transport.assert_called_once()
        self.assertEqual([flags for _, flags in self.power_calls], [0x80000001, 0x80000000])

    def test_route_verifier_must_affirmatively_qualify_the_read(self):
        for result in (False, None, 1):
            with self.subTest(result=result):
                self.run_entry(iter([None]), verify_route=lambda result=result: result)
                self.transport.assert_not_called()
                self.assertEqual(self.power_calls, [])

    def test_lost_console_during_route_qualification_refuses_veto_read_and_hold(self):
        def qualify_route():
            self.owner.return_value = False
            return True

        self.run_entry(iter([None]), verify_route=qualify_route)
        self.transport.assert_not_called()
        self.assertEqual(self.power_calls, [])
