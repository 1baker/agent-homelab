"""Verify the fixed WSL route without launching WSL or SSH."""

import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from subprocess import DEVNULL, PIPE, TimeoutExpired
from threading import Event
from unittest.mock import Mock, patch

from agent_homelab import agent_wake_wsl_transport as transport
from agent_homelab.agent_wake import WAKE_RECORD_BYTES
from agent_homelab.agent_wake_reader import observe_windows_snapshot

CLEAR = b'{"disabled":false,"sleep_intended":null,"lock_present":false}\n'
ROUTE = {
    "wsl_executable": r"C:\Windows\System32\wsl.exe",
    "distribution": "Fixture",
    "linux_user": "fixture_user",
    "bastion_alias": "fixture.invalid",
    "remote_reader": "/opt/example/read-veto",
}


class WakeWslTransportTests(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.snapshot = home / "state.json"
        self.snapshot.write_bytes(b'{"at":1000,"seq":1,"reasons":["turn"],"busy":true}\n')
        self.qualify = Mock(return_value=True)
        self.read = transport.bind_bastion_veto_reader(**ROUTE, verify_limited_route=self.qualify)
        self.launch = self.enterContext(patch.object(transport, "Popen"))

    def process(self, stdout=CLEAR, status=0):
        process = self.launch.return_value
        process.stdout = BytesIO(stdout)
        process.wait.return_value = status
        process.poll.return_value = status
        return process

    def observe(self, clock=lambda: 1001):
        return observe_windows_snapshot(self.snapshot, read_clock=clock, read_bastion_entries=self.read)

    def test_one_fixed_qualified_launch_feeds_existing_receiver(self):
        process = self.process()
        self.assertIs(self.observe()[2], False)
        self.qualify.assert_called_once_with()
        self.launch.assert_called_once_with(
            (
                ROUTE["wsl_executable"],
                "--distribution",
                "Fixture",
                "--user",
                "fixture_user",
                "--exec",
                "/usr/bin/timeout",
                "--kill-after=1s",
                "5s",
                "/usr/bin/ssh",
                "-T",
                "-a",
                "-x",
                "-oBatchMode=yes",
                "-oStrictHostKeyChecking=yes",
                "-oClearAllForwardings=yes",
                "-oConnectTimeout=3",
                "fixture.invalid",
                "/opt/example/read-veto",
            ),
            executable=ROUTE["wsl_executable"],
            shell=False,
            stdin=DEVNULL,
            stdout=PIPE,
            stderr=DEVNULL,
            bufsize=0,
        )
        self.assertTrue(process.stdout.closed)
        process.kill.assert_not_called()
        with self.assertRaises(TypeError):
            self.read("/different/request-path")

    def test_unqualified_route_never_launches(self):
        for result in (False, None, 1):
            with self.subTest(result=result):
                self.qualify.return_value = result
                self.assertIsNone(self.observe()[2])
        self.qualify.side_effect = OSError("token cannot be verified")
        self.assertIsNone(self.observe()[2])
        self.launch.assert_not_called()

    def test_untrusted_command_shapes_are_refused_at_binding(self):
        cases = (
            ("wsl_executable", "wsl.exe"),
            ("wsl_executable", r"\\fixture.invalid\share\wsl.exe"),
            ("wsl_executable", r"C:\Windows\..\wsl.exe"),
            ("distribution", "--exec"),
            ("linux_user", "fixture_user extra"),
            ("bastion_alias", "-F"),
            ("remote_reader", "/opt/example/../read-veto"),
            ("remote_reader", "/opt/example/read-veto;other"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                transport.bind_bastion_veto_reader(**{**ROUTE, field: value}, verify_limited_route=self.qualify)
        self.launch.assert_not_called()

    def test_launch_or_exit_failure_cannot_release_a_clear_frame(self):
        self.launch.side_effect = OSError("launch failed")
        self.assertIsNone(self.observe()[2])
        self.launch.side_effect = None
        self.process(status=1)
        self.assertIsNone(self.observe()[2])

    def test_incomplete_or_oversized_output_stays_unknown(self):
        for payload in (CLEAR[:-1], CLEAR + CLEAR, b"x" * (WAKE_RECORD_BYTES + 1)):
            with self.subTest(size=len(payload)):
                self.process(payload)
                self.assertIsNone(self.observe()[2])
        process = self.process(b"x" * (WAKE_RECORD_BYTES + 10))
        stream = process.stdout
        self.enterContext(patch.object(stream, "read", wraps=stream.read))
        self.assertIsNone(self.observe()[2])
        stream.read.assert_called_once_with(WAKE_RECORD_BYTES + 1)

    def test_outer_deadline_terminates_a_process_with_stalled_stdout(self):
        released, finished = Event(), Event()

        class StalledPipe(BytesIO):
            def read(self, size):
                try:
                    if not released.wait(2):
                        raise OSError("test process did not release the pipe")
                    return super().read(size)
                finally:
                    finished.set()

        process = self.process()
        process.stdout = StalledPipe()
        process.poll.return_value = None
        process.kill.side_effect = released.set
        with patch.object(transport, "OUTER_TIMEOUT", 0.05):
            self.assertIsNone(self.observe()[2])
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=transport.KILL_TIMEOUT)
        self.assertTrue(finished.wait(1))

    def test_eof_without_timely_process_exit_stays_unknown(self):
        process = self.process()
        process.poll.return_value = None
        process.wait.side_effect = (TimeoutExpired("fixture", 1), 0)
        self.assertIsNone(self.observe()[2])
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)

    def test_uncertain_cleanup_prevents_another_launch_on_the_binding(self):
        process = self.process()
        process.poll.return_value = None
        process.wait.side_effect = TimeoutExpired("fixture", 1)
        self.assertIsNone(self.observe()[2])
        self.assertIsNone(self.observe()[2])
        self.launch.assert_called_once()
        process.kill.assert_called_once_with()

    def test_failed_process_readback_prevents_another_launch_on_the_binding(self):
        process = self.process()
        process.poll.side_effect = OSError("cannot read process state")
        self.assertIsNone(self.observe()[2])
        self.assertIsNone(self.observe()[2])
        self.launch.assert_called_once()

    def test_reader_start_and_pipe_close_failure_still_reaps_and_blocks_relaunch(self):
        process = self.process()
        process.poll.return_value = None
        with (
            patch.object(transport.Thread, "start", side_effect=RuntimeError("reader start failed")),
            patch.object(process.stdout, "close", side_effect=OSError("pipe close failed")),
        ):
            self.assertIsNone(self.observe()[2])

        replacement = Mock(stdout=BytesIO(CLEAR))
        replacement.wait.return_value = replacement.poll.return_value = 0
        self.launch.return_value = replacement
        self.assertIsNone(self.observe()[2])
        self.launch.assert_called_once()
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=transport.KILL_TIMEOUT)

    def test_reader_creation_failure_still_cleans_up(self):
        process = self.process()
        process.poll.return_value = None
        with patch.object(transport, "Thread", side_effect=RuntimeError("reader creation failed")):
            self.assertIsNone(self.observe()[2])
        self.assertTrue(process.stdout.closed)
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=transport.KILL_TIMEOUT)

    def test_process_readback_failure_still_closes_unowned_pipe(self):
        process = self.process()
        process.poll.side_effect = OSError("cannot read process state")
        with patch.object(transport.Thread, "start", side_effect=RuntimeError("reader start failed")):
            self.assertIsNone(self.observe()[2])
        self.assertTrue(process.stdout.closed)
        self.assertIsNone(self.observe()[2])
        self.launch.assert_called_once()

    def test_started_reader_pipe_close_failure_blocks_relaunch(self):
        process = self.process()
        with patch.object(process.stdout, "close", side_effect=OSError("pipe close failed")):
            self.assertIsNone(self.observe()[2])
        replacement = Mock(stdout=BytesIO(CLEAR))
        replacement.wait.return_value = replacement.poll.return_value = 0
        self.launch.return_value = replacement
        self.assertIsNone(self.observe()[2])
        self.launch.assert_called_once()

    def test_complete_but_late_response_stays_unknown(self):
        self.process()
        with patch.object(transport, "monotonic", side_effect=(10, 10, 17, 18)):
            self.assertIsNone(self.observe()[2])

    def test_freshness_is_checked_again_after_receipt(self):
        self.process()
        ticks = iter((1000, 1301))
        self.assertEqual(self.observe(lambda: next(ticks)), (1301, None, None))
        self.launch.assert_called_once()


PROOF = b'{"publication":{"generation":"11111111111111111111111111111111","at":100},"captured_at":101}\n'
ACK = b"cleared\n"
WARNING = b"veto terminal proof retention requires review\n"
WRITER_ROUTE = {key: value for key, value in ROUTE.items() if key != "remote_reader"}
WRITER_ROUTE["remote_writer"] = "/opt/example/clear-veto"


class ProofSink(BytesIO):
    def close(self):
        if not self.closed:
            self.sent = self.getvalue()
        super().close()


class WakeWslWriterTransportTests(unittest.TestCase):
    def setUp(self):
        self.qualify = Mock(return_value=True)
        self.launch = self.enterContext(patch.object(transport, "Popen"))

    def bind(self, proof=PROOF, **route):
        return transport.bind_bastion_sleep_clear(
            **{**WRITER_ROUTE, **route}, verify_limited_route=self.qualify, proof=proof
        )

    def process(self, stdout=ACK, stderr=b"", status=0, stdin=None):
        process = self.launch.return_value
        process.stdin = ProofSink() if stdin is None else stdin
        process.stdout = BytesIO(stdout)
        process.stderr = BytesIO(stderr)
        process.wait.return_value = status
        process.poll.return_value = status
        return process

    def test_qualified_writer_sends_exact_bytes_and_returns_one_confirmation(self):
        process = self.process(stderr=WARNING)
        clear = self.bind()
        self.assertTrue(clear().retention_warning)
        self.assertEqual(process.stdin.sent, PROOF)
        self.assertTrue(process.stdin.closed and process.stdout.closed and process.stderr.closed)
        argv = self.launch.call_args.args[0]
        self.assertEqual(argv[-2:], ("fixture.invalid", "/opt/example/clear-veto"))
        self.assertIn("-oStrictHostKeyChecking=yes", argv)
        self.assertNotIn(PROOF.decode(), argv)
        self.assertEqual(self.launch.call_args.kwargs["stdin"], PIPE)
        self.assertEqual(self.launch.call_args.kwargs["stderr"], PIPE)
        with self.assertRaises(TypeError):
            clear(b"replace-request")
        with self.assertRaisesRegex(OSError, "already attempted"):
            clear()
        self.launch.assert_called_once()

    def test_binding_rejects_invalid_proof_or_writer_path(self):
        for proof in (b"", b"x" * (WAKE_RECORD_BYTES + 1), b"truncated", bytearray(PROOF)):
            with self.subTest(proof_type=type(proof)), self.assertRaises(ValueError):
                self.bind(proof)
        with self.assertRaises(ValueError):
            self.bind(remote_writer="/opt/example/../clear-veto")
        self.launch.assert_not_called()

    def test_no_effect_on_unqualified_route(self):
        self.qualify.return_value = False
        clear = self.bind()
        with self.assertRaises(PermissionError):
            clear()
        self.launch.assert_not_called()

    def test_unconfirmed_result_spends_the_attempt(self):
        for stdout, stderr, status in (
            (ACK[:-1], b"", 0),
            (ACK + ACK, b"", 0),
            (ACK, b"unexpected output\n", 0),
            (ACK, b"x" * (WAKE_RECORD_BYTES + 1), 0),
            (ACK, b"", 1),
        ):
            with self.subTest(status=status, stdout_size=len(stdout), stderr_size=len(stderr)):
                self.launch.reset_mock()
                self.process(stdout=stdout, stderr=stderr, status=status)
                clear = self.bind()
                with self.assertRaises((OSError, ValueError)):
                    clear()
                with self.assertRaisesRegex(OSError, "already attempted"):
                    clear()
                self.launch.assert_called_once()

    def test_partial_input_cannot_confirm_even_with_clean_stdout(self):
        class ShortPipe(ProofSink):
            def write(self, payload):
                return super().write(payload[:3])

        process = self.process(stdin=ShortPipe())
        clear = self.bind()
        with self.assertRaises(OSError):
            clear()
        self.assertEqual(process.stdin.sent, PROOF[:3])
        with self.assertRaisesRegex(OSError, "already attempted"):
            clear()
        self.launch.assert_called_once()

    def test_stalled_input_terminates_and_never_replays(self):
        released = Event()

        class StalledPipe(ProofSink):
            def write(self, payload):
                if not released.wait(2):
                    raise OSError("test process did not release input")
                return super().write(payload)

        process = self.process(stdin=StalledPipe())
        process.poll.return_value = None
        process.kill.side_effect = released.set
        clear = self.bind()
        with patch.object(transport, "OUTER_TIMEOUT", 0.05), self.assertRaises(TimeoutError):
            clear()
        process.kill.assert_called_once()
        self.assertTrue(process.stdin.closed and process.stdout.closed and process.stderr.closed)
        with self.assertRaisesRegex(OSError, "already attempted"):
            clear()
        self.launch.assert_called_once()

    def test_uncertain_pipe_cleanup_withholds_confirmation(self):
        process = self.process()
        clear = self.bind()
        with patch.object(process.stderr, "close", side_effect=OSError("close failed")), self.assertRaises(OSError):
            clear()
        self.assertTrue(process.stdin.closed and process.stdout.closed)
        with self.assertRaisesRegex(OSError, "already attempted"):
            clear()
        self.launch.assert_called_once()

    def test_writer_coordination_failure_refuses_before_spawn(self):
        self.process()
        clear = self.bind()
        first_future = transport.Future()
        with (
            patch.object(transport, "Future", side_effect=(first_future, MemoryError("fixture allocation failure"))),
            self.assertRaises(MemoryError),
        ):
            clear()
        self.launch.assert_not_called()
        with self.assertRaisesRegex(OSError, "already attempted"):
            clear()
        self.launch.assert_not_called()

    def test_post_spawn_pipe_lookup_failure_kills_and_closes_remaining_pipes(self):
        process = self.process()
        process.poll.return_value = None

        class BrokenPipeLookup:
            def __getattr__(self, name):
                if name == "stderr":
                    raise OSError("fixture could not resolve the diagnostic pipe")
                return getattr(process, name)

        self.launch.return_value = BrokenPipeLookup()
        clear = self.bind()
        with self.assertRaises(OSError):
            clear()
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=transport.KILL_TIMEOUT)
        self.assertTrue(process.stdin.closed and process.stdout.closed)
        with self.assertRaisesRegex(OSError, "already attempted"):
            clear()
        self.launch.assert_called_once()
