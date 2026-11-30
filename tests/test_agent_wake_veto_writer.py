"""Exercise coordinated bastion writes against disposable authority paths."""

import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest.mock import patch

from agent_homelab import agent_wake as wake
from agent_homelab import agent_wake_veto as veto


class WakeVetoWriterTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.home / ".config/agent-wake"
        self.authority = self.home / ".local/state/agent-wake"
        self.maintenance = self.home / ".local/state/maintenance"
        for directory in (self.config, self.authority, self.maintenance):
            directory.mkdir(parents=True)
        self.lock = self.authority / "veto.lock"
        self.lock.write_bytes(b"v1 ready\n")
        self.lock.chmod(0o600)
        self.disable = self.config / "DISABLE"
        self.marker = self.authority / "sleep-intended"

    def observe(self):
        return wake.inspect_bastion_veto(
            now=1000,
            read_entries=lambda: veto.read_bastion_entries(self.home, writer_protocol_verified=True),
        )

    def test_coordinated_set_and_clear_publish_the_fixed_markers(self):
        original_inode = self.lock.stat().st_ino
        veto.write_bastion_veto(self.home, disabled=True, sleep_intended={"generation": "sleep-1", "at": 990})
        self.assertEqual(self.observe().flags, (True, True, False))
        self.assertEqual(self.disable.read_bytes(), b"")
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.disable.stat().st_mode & 0o777, 0o600)

        veto.write_bastion_veto(self.home, disabled=False, clear_generation="sleep-1")
        self.assertEqual(self.observe().flags, (False, False, False))
        self.assertEqual(self.lock.stat().st_ino, original_inode)
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertEqual(list(self.config.iterdir()), [])
        self.assertEqual(list(self.authority.iterdir()), [self.lock])

    def test_generation_mismatch_keeps_both_entries_and_ready_unchanged(self):
        veto.write_bastion_veto(self.home, sleep_intended={"generation": "sleep-2", "at": 990})
        original = self.marker.read_bytes()
        with self.assertRaisesRegex(ValueError, "generation mismatch"):
            veto.write_bastion_veto(self.home, disabled=True, clear_generation="sleep-1")
        self.assertEqual(self.marker.read_bytes(), original)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")

    def test_missing_or_incomplete_lock_never_starts_a_transition(self):
        self.lock.unlink()
        with self.assertRaises(FileNotFoundError):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertFalse(self.lock.exists())
        self.lock.write_bytes(b"v1 changing\n")
        self.lock.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 changing\n")

    def test_readers_and_other_writers_refuse_the_middle_of_a_transition(self):
        veto.write_bastion_veto(self.home, disabled=True)
        reached_middle, finish = Event(), Event()
        write_entry = veto._write_entry

        def pause_after_marker(parent, name, payload):
            write_entry(parent, name, payload)
            if name == "sleep-intended":
                reached_middle.set()
                self.assertTrue(finish.wait(timeout=10))

        with patch.object(veto, "_write_entry", pause_after_marker), ThreadPoolExecutor(max_workers=1) as pool:
            writer = pool.submit(
                veto.write_bastion_veto,
                self.home,
                disabled=False,
                sleep_intended={"generation": "sleep-1", "at": 990},
            )
            try:
                self.assertTrue(reached_middle.wait(timeout=10))
                self.assertTrue(self.disable.is_file() and self.marker.is_file())
                self.assertEqual(self.observe(), wake.UNKNOWN_VETO)
                with self.assertRaises(BlockingIOError):
                    veto.write_bastion_veto(self.home, disabled=True)
            finally:
                finish.set()
            writer.result(timeout=10)
        self.assertEqual(self.observe().flags, (False, True, False))

    def test_failed_second_mutation_retains_the_interruption_fence(self):
        veto.write_bastion_veto(self.home, disabled=True)
        unlink = os.unlink

        def fail_disable(path, **kwargs):
            if path == "DISABLE":
                raise PermissionError("DISABLE removal refused")
            return unlink(path, **kwargs)

        with patch("os.unlink", fail_disable), self.assertRaisesRegex(PermissionError, "removal refused"):
            veto.write_bastion_veto(self.home, disabled=False, sleep_intended={"generation": "sleep-1", "at": 990})
        self.assertTrue(self.disable.is_file() and self.marker.is_file())
        self.assertEqual(self.lock.read_bytes(), b"v1 changing\n")
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)

    def test_both_durability_barriers_precede_ready(self):
        lock_inode = self.lock.stat().st_ino
        directory_inode = self.config.stat().st_ino
        fsync, replace = os.fsync, os.replace
        events = []

        def record_fsync(fd):
            inode = os.fstat(fd).st_ino
            if inode == lock_inode:
                events.append(os.pread(fd, 32, 0))
            else:
                events.append("directory sync" if inode == directory_inode else "file sync")
            fsync(fd)

        def record_rename(source, target, *, src_dir_fd, dst_dir_fd):
            self.assertEqual(src_dir_fd, dst_dir_fd)
            self.assertEqual(os.fstat(src_dir_fd).st_ino, directory_inode)
            events.append(("rename", target))
            replace(source, target, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        with patch("os.fsync", record_fsync), patch("os.replace", record_rename):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertEqual(
            events,
            [b"v1 changing\n", "file sync", ("rename", "DISABLE"), "directory sync", b"v1 ready\n"],
        )

    def test_failed_ready_sync_restores_changing_before_readers_reenter(self):
        inode = self.lock.stat().st_ino
        fsync = os.fsync

        def fail_ready(fd):
            if os.fstat(fd).st_ino == inode and os.pread(fd, 32, 0) == b"v1 ready\n":
                raise OSError("ready sync failed")
            fsync(fd)

        with patch("os.fsync", fail_ready), self.assertRaisesRegex(OSError, "ready sync failed"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertTrue(self.disable.is_file())
        self.assertEqual(self.lock.read_bytes(), b"v1 changing\n")
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)
