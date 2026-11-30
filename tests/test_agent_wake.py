import json
import sys
import threading
import unittest
from unittest.mock import Mock

from agent_homelab import agent_wake as wake


class AgentWakeTests(unittest.TestCase):
    def sample(self, **changes):
        fields = dict(
            now=100_000,
            seq=17,
            turns=(),
            live_handoff_age=3600,
            pro_pending=0,
            helpers_active=0,
            claude_unclaimed=0,
            claude_running=False,
        )
        return wake.busy_state(**(fields | changes))

    def check(self, **changes):
        fields = dict(
            now=100_400,
            last_good=self.sample(turns=((0, "work"),)),
            pulled_at=100_000,
            polls=((100_100, "unreachable"), (100_250, "unreachable"), (100_400, "unreachable")),
            attempts=(),
            read_veto=lambda: (False, False, False),
        )
        return wake.dry_run(**(fields | changes))

    def test_content_free_schema_real_activity_only(self):
        self.assertEqual(self.sample(), dict(at=100_000, seq=17, busy=False, reasons=[]))
        for field, value, reason in [
            ("turns", ((599, "work"), (0, "nudge_no_work")), "turn"),
            ("live_handoff_age", 3599, "handoff"),
            ("pro_pending", 1, "pro"),
            ("helpers_active", 1, "helper"),
            ("claude_unclaimed", 1, "waiter"),
            ("claude_running", True, "waiter"),
        ]:
            self.assertEqual(self.sample(**{field: value})["reasons"], [reason])
        self.assertEqual(self.sample(turns=((600, "work"), (0, "nudge_blocked"), (1, "nudge_no_work")))["reasons"], [])

    def metadata(self, **changes):
        return {
            "at": 100_000,
            "seq": 17,
            "turns": [(50, "work")],
            "live_handoff_age": 3600,
            "pro_pending": 0,
            "helpers_active": 0,
            "claude_unclaimed": 0,
            "claude_running": False,
        } | changes

    def test_metadata_produces_canonical_snapshot_bytes_at_observation_time(self):
        inputs = self.metadata()
        read_inputs = Mock(return_value=inputs)
        self.assertEqual(
            wake.collect_busy_snapshot(now=100_300, read_inputs=read_inputs),
            b'{"at":100000,"seq":17,"reasons":["turn"],"busy":true}\n',
        )
        read_inputs.assert_called_once_with()
        self.assertIsNone(wake.collect_busy_snapshot(now=100_301, read_inputs=read_inputs))
        self.assertIsNone(wake.collect_busy_snapshot(now=99_999, read_inputs=read_inputs))
        for invalid in (None, inputs | {"seq": True}, inputs | {"message": "private"}, inputs | {"turns": None}):
            with self.subTest(invalid=invalid):
                self.assertIsNone(wake.collect_busy_snapshot(now=100_000, read_inputs=Mock(return_value=invalid)))
        self.assertIsNone(wake.collect_busy_snapshot(now=100_000, read_inputs=Mock(side_effect=OSError)))
        idle = inputs | {"turns": [(0, "nudge_no_work"), (5, "nudge_blocked")]}
        self.assertEqual(
            wake.collect_busy_snapshot(now=100_000, read_inputs=lambda: idle),
            b'{"at":100000,"seq":17,"reasons":[],"busy":false}\n',
        )

    def test_snapshot_decoder_error_is_unknown(self):
        def read_inputs():
            return json.loads("{")

        self.assertIsNone(wake.collect_busy_snapshot(now=100_000, read_inputs=read_inputs))

    def test_snapshot_unencodable_sequence_is_unknown(self):
        threshold = sys.int_info.str_digits_check_threshold
        inputs = self.metadata(seq=10**threshold)
        original = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(threshold)
            self.assertIsNone(wake.collect_busy_snapshot(now=100_000, read_inputs=lambda: inputs))
        finally:
            sys.set_int_max_str_digits(original)

    def test_unknown_inputs(self):
        for changes in [
            dict(pro_pending=None),
            dict(turns=((-1, "work"),)),
            dict(seq=True),
            dict(helpers_active=True),
            dict(claude_running=1),
            dict(now=False),
        ]:
            self.assertIsNone(self.sample(**changes))

    def test_qualified_ordinary_wake_and_lease(self):
        self.assertEqual(self.check(), "would_wake")
        self.assertEqual(self.check(last_good=self.sample(now=99_700, pro_pending=1)), "would_wake")
        self.assertEqual(self.check(last_good=self.sample(now=99_699, pro_pending=1)), "stale_state")
        self.assertEqual(self.check(pulled_at=99_999), "stale_state")
        polls = tuple((100_480 + 120 * i, "unreachable") for i in range(57))
        self.assertEqual(self.check(now=107_200, polls=polls), "would_wake")
        self.assertNotEqual(self.check(now=107_320, polls=polls + ((107_320, "unreachable"),)), "would_wake")
        late = tuple((at + 1, state) for at, state in polls)
        self.assertNotEqual(self.check(now=107_201, polls=late), "would_wake")

    def test_fresh_veto_and_refused_unknown(self):
        for veto in [
            (True, False, False),
            (False, True, False),
            (False, False, True),
            (False, None, False),
            (0, 0, 0),
            None,
        ]:
            with self.subTest(veto=veto):
                self.assertNotEqual(self.check(read_veto=Mock(return_value=veto)), "would_wake")
        self.assertNotEqual(self.check(read_veto=Mock(side_effect=OSError)), "would_wake")

    def test_bastion_marker_written_after_last_pull_vetoes_ordinary_wake(self):
        entries = {"disabled": False, "sleep_intended": None, "lock_present": False}
        read_entries = Mock(side_effect=lambda: entries.copy())

        def read_veto():
            return wake.inspect_bastion_veto(now=100_400, read_entries=read_entries).flags

        self.assertEqual(self.check(read_veto=read_veto), "would_wake")
        entries["sleep_intended"] = {"generation": "fixture", "at": 100_399}
        self.assertEqual(self.check(read_veto=read_veto), "veto_or_unknown")
        self.assertEqual(read_entries.call_count, 2)

    def test_bastion_decoder_error_vetoes_ordinary_wake(self):
        def read_entries():
            return json.loads("{")

        def read_veto():
            return wake.inspect_bastion_veto(now=100_400, read_entries=read_entries).flags

        self.assertEqual(read_veto(), (None, None, None))
        self.assertEqual(self.check(read_veto=read_veto), "veto_or_unknown")

    def test_bastion_veto_requires_all_three_typed_observations(self):
        clear = {"disabled": False, "sleep_intended": None, "lock_present": False}
        results = (
            (clear | {"disabled": True}, (True, False, False)),
            (clear | {"lock_present": True}, (False, False, True)),
            ({"disabled": False, "lock_present": False}, (None, None, None)),
            (clear | {"lock_present": 0}, (None, None, None)),
            (clear | {"sleep_intended": {"generation": "fixture", "at": 100_401}}, (None, None, None)),
            (clear | {"sleep_intended": "unparsed marker"}, (None, None, None)),
        )
        for entries, flags in results:
            with self.subTest(entries=entries):
                observation = wake.inspect_bastion_veto(now=100_400, read_entries=Mock(return_value=entries))
                self.assertEqual(observation.flags, flags)
                self.assertFalse(observation.stale_sleep_marker)
                self.assertEqual(self.check(read_veto=Mock(return_value=observation.flags)), "veto_or_unknown")
        denied = wake.inspect_bastion_veto(now=100_400, read_entries=Mock(side_effect=PermissionError))
        self.assertEqual(denied.flags, (None, None, None))

    def test_stale_marker_report_never_clears_the_veto(self):
        marker = {"generation": "fixture", "at": 56_799}
        entries = {"disabled": False, "sleep_intended": marker, "lock_present": False}
        for now, reachable, state, expected in [
            (99_999, True, self.sample(now=99_999), False),
            (100_000, True, self.sample(now=99_700), True),
            (100_000, True, self.sample(now=99_699), False),
            (100_000, False, self.sample(), False),
            (100_000, True, None, False),
        ]:
            with self.subTest(now=now, reachable=reachable, expected=expected):
                observation = wake.inspect_bastion_veto(
                    now=now, read_entries=lambda: entries, pc_reachable=reachable, pc_state=state
                )
                self.assertEqual(observation.flags, (False, True, False))
                self.assertIs(observation.stale_sleep_marker, expected)
        self.assertEqual(marker, {"generation": "fixture", "at": 56_799})

    def test_invalid_inputs_misses_and_caps(self):
        for changes in [
            dict(last_good=None),
            dict(last_good=self.sample()),
            dict(last_good=self.sample() | {"busy": True}),
            dict(now=100_401),
            dict(polls=((100_400, "unreachable"),) * 3),
            dict(polls=((100_100, "unreachable"), (100_250, "reachable"), (100_400, "unreachable"))),
            dict(polls=((100_001, "unreachable"), (100_250, "unreachable"), (100_400, "unreachable"))),
            dict(attempts=None),
            dict(attempts=(100_401,)),
            dict(attempts=(100_399,)),
            dict(attempts=(98000,) * 2),
            dict(attempts=tuple(range(90000, 90006))),
        ]:
            self.assertNotEqual(self.check(**changes), "would_wake")
        self.assertEqual(self.check(attempts=(99200,)), "would_wake")

    def test_keep_awake_holds_system_only_then_releases_on_all_exit_paths(self):
        busy = self.sample(pro_pending=1)
        for second in [
            (100_301, busy, False),
            (100_100, busy, True),
            (100_100, busy, None),
            (100_100, self.sample(), False),
            (99_999, busy, False),
            (100_100, None, False),
        ]:
            setter = Mock(return_value=1)
            wake.keep_awake(iter([(100_300, busy, False), second]), setter)
            self.assertEqual([c.args[0] for c in setter.call_args_list], [0x80000001, 0x80000000])

        def interrupted():
            yield (100_000, busy, False)
            raise OSError

        setter = Mock(return_value=1)
        with self.assertRaises(OSError):
            wake.keep_awake(interrupted(), setter)
        self.assertEqual(setter.call_args_list[-1].args, (0x80000000,))

    def test_stalled_reader_expires_on_owner_thread_and_late_copy_does_not_rearm(self):
        owner = threading.get_ident()
        released = threading.Event()
        calls = []
        busy = self.sample(pro_pending=1)
        sample = (busy["at"] + wake.FRESH_SECONDS, busy, False)

        def observations():
            yield sample
            self.assertTrue(released.wait(3), "reader remained blocked waiting for release")
            yield sample
            yield (100_301, self.sample(now=100_301, seq=18, pro_pending=1), False)

        def setter(flags):
            calls.append((threading.get_ident(), flags))
            if flags == wake.ES_CONTINUOUS:
                released.set()
            return 1

        wake.keep_awake(observations(), setter)
        self.assertEqual(calls, [(owner, 0x80000001), (owner, 0x80000000)] * 2)
