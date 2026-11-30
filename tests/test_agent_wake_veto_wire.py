"""Exercise the bastion veto response through the existing Windows callback."""

import json
import sys
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import patch

from agent_homelab.agent_wake import WAKE_RECORD_BYTES
from agent_homelab.agent_wake_reader import observe_windows_snapshot
from agent_homelab.agent_wake_veto_wire import decode_bastion_veto_response, encode_bastion_veto_response

CLEAR = b'{"disabled":false,"sleep_intended":null,"lock_present":false}\n'


class WakeVetoWireTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.home / ".config/agent-wake"
        self.authority = self.home / ".local/state/agent-wake"
        self.maintenance = self.home / ".local/state/maintenance"
        for parent in (self.config, self.authority, self.maintenance):
            parent.mkdir(parents=True)
        lock = self.authority / "veto.lock"
        lock.write_bytes(b"v1 ready\n")
        lock.chmod(0o600)
        self.snapshot = self.authority / "state.json"
        self.snapshot.write_bytes(b'{"at":1000,"seq":1,"reasons":["turn"],"busy":true}\n')

    def response(self):
        return encode_bastion_veto_response(self.home, writer_protocol_verified=True)

    def observe(self, read_response):
        return observe_windows_snapshot(
            self.snapshot,
            read_clock=lambda: 1001,
            read_bastion_entries=lambda: decode_bastion_veto_response(read_response()),
        )

    def test_clear_and_each_veto_reach_the_windows_callback(self):
        self.assertEqual(self.response(), CLEAR)
        self.assertIs(self.observe(self.response)[2], False)
        for path, data in (
            (self.config / "DISABLE", b""),
            (self.authority / "sleep-intended", b'{"generation":"one","at":990}\n'),
            (self.maintenance / "lock.json", b""),
        ):
            with self.subTest(entry=path.name):
                path.write_bytes(data)
                try:
                    self.assertIs(self.observe(self.response)[2], True)
                finally:
                    path.unlink()

    def test_pending_or_unqualified_producer_yields_unknown(self):
        with self.assertRaises(PermissionError):
            encode_bastion_veto_response(self.home)
        self.assertIsNone(self.observe(lambda: encode_bastion_veto_response(self.home))[2])
        (self.authority / "veto.pending").touch(mode=0o600)
        with self.assertRaises(ValueError):
            self.response()
        self.assertIsNone(self.observe(self.response)[2])

    def test_bad_frames_and_entries_are_rejected_without_clear(self):
        payloads = (
            None,
            b"",
            CLEAR[:-1],
            CLEAR[:-4] + b"\n",
            CLEAR + CLEAR,
            b"\xff\n",
            b"null\n",
            b'{"disabled":false,"sleep_intended":null}\n',
            b'{"disabled":false,"sleep_intended":null,"lock_present":false,"writer_protocol_verified":true}\n',
            b'{"disabled":false,"disabled":false,"sleep_intended":null,"lock_present":false}\n',
            b'{"disabled":0,"sleep_intended":null,"lock_present":false}\n',
            b'{"disabled":false,"sleep_intended":{"generation":"","at":1000},"lock_present":false}\n',
            b'{"disabled":false,"sleep_intended":{"generation":"one","at":true},"lock_present":false}\n',
            b'{"disabled":false,"sleep_intended":{"generation":"one","at":1000,"at":1001},"lock_present":false}\n',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    decode_bastion_veto_response(payload)
                self.assertIsNone(self.observe(lambda payload=payload: payload)[2])

    def test_exact_size_bound_on_receiver_and_oversized_producer(self):
        limit = CLEAR[:-1] + b" " * (WAKE_RECORD_BYTES - len(CLEAR)) + b"\n"
        self.assertIs(self.observe(lambda: limit)[2], False)
        over = limit[:-1] + b" \n"
        with self.assertRaises(ValueError):
            decode_bastion_veto_response(over)
        self.assertIsNone(self.observe(lambda: over)[2])

        marker = self.authority / "sleep-intended"
        marker.write_text(json.dumps({"generation": "a" * (WAKE_RECORD_BYTES - 65), "at": 1}))
        self.assertLess(marker.stat().st_size, WAKE_RECORD_BYTES)
        with self.assertRaises(ValueError):
            self.response()

    def test_future_marker_remains_unknown_on_the_receivers_clock(self):
        (self.authority / "sleep-intended").write_bytes(b'{"generation":"one","at":1002}\n')
        self.assertIsNone(self.observe(self.response)[2])

    def test_windows_decoder_import_does_not_load_posix_veto_reader(self):
        import agent_homelab.agent_wake_veto_wire as wire

        spec = spec_from_file_location("agent_homelab._windows_wire_test", wire.__file__)
        module = module_from_spec(spec)
        with patch.dict(sys.modules, {"fcntl": None, "agent_homelab.agent_wake_veto": None}):
            spec.loader.exec_module(module)
            self.assertEqual(module.decode_bastion_veto_response(CLEAR)["disabled"], False)
