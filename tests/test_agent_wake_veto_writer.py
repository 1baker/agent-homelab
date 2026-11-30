"""Exercise coordinated bastion writes against disposable authority paths."""

import json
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
        self.pending = self.authority / "veto.pending"

    def observe(self):
        return wake.inspect_bastion_veto(
            now=1000,
            read_entries=lambda: veto.read_bastion_entries(self.home, writer_protocol_verified=True),
        )

    def leave_completed_postimage(self):
        unlink = os.unlink

        def refuse_pending_unlink(name, **kwargs):
            if name == "veto.pending":
                raise OSError("fixture interruption before retirement")
            unlink(name, **kwargs)

        with patch("os.unlink", refuse_pending_unlink), self.assertRaisesRegex(OSError, "fixture interruption"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertEqual(self.observe().flags, (None, None, None))

    def leave_recognized_partial_state(self):
        original_marker = {"generation": "before", "at": 900}
        veto.write_bastion_veto(self.home, sleep_intended=original_marker)
        self.disable.write_bytes(b"prior hold\n")
        self.disable.chmod(0o640)
        write = veto._write_entry

        def stop_before_marker(parent, name, payload):
            if name == "sleep-intended":
                raise OSError("fixture interruption before second entry")
            write(parent, name, payload)

        with (
            patch.object(veto, "_write_entry", stop_before_marker),
            self.assertRaisesRegex(OSError, "fixture interruption"),
        ):
            veto.write_bastion_veto(self.home, disabled=True, sleep_intended={"generation": "after", "at": 901})
        self.assertEqual(self.disable.read_bytes(), b"")
        self.assertEqual(self.observe().flags, (None, None, None))
        return original_marker

    def test_durable_journal_binds_real_pending_and_lock_inodes(self):
        self.leave_completed_postimage()
        journal = json.loads(self.pending.read_bytes())
        self.assertEqual(journal["pending"], [self.pending.stat().st_dev, self.pending.stat().st_ino])
        self.assertEqual(journal["lock"], [self.lock.stat().st_dev, self.lock.stat().st_ino])
        self.assertEqual(set(journal["before"]), {"DISABLE"})
        self.assertIsNone(journal["before"]["DISABLE"])
        self.assertNotEqual(journal["before_sha256"], journal["after_sha256"])

    def test_recovery_confirms_complete_postimage(self):
        self.leave_completed_postimage()
        self.assertEqual(veto.recover_bastion_veto(self.home), "postimage")
        self.assertEqual(self.observe().flags, (True, False, False))
        self.assertFalse(self.pending.exists())

    def test_recovery_retains_untouched_preimage_when_journal_sync_interrupted(self):
        sync = os.fsync
        identity = self.authority.stat().st_ino

        def fail_pending_sync(fd):
            if os.fstat(fd).st_ino == identity and self.pending.exists():
                raise OSError("fixture pending sync interrupted")
            sync(fd)

        with patch("os.fsync", fail_pending_sync), self.assertRaisesRegex(OSError, "pending sync interrupted"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertEqual(veto.recover_bastion_veto(self.home), "preimage")
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.observe().flags, (False, False, False))

    def test_recovery_restores_recognized_partial_transition_exactly(self):
        original_marker = self.leave_recognized_partial_state()
        original_lock = self.lock.stat().st_ino
        self.assertEqual(veto.recover_bastion_veto(self.home), "preimage")
        self.assertEqual(self.disable.read_bytes(), b"prior hold\n")
        self.assertEqual(self.disable.stat().st_mode & 0o777, 0o640)
        self.assertEqual(json.loads(self.marker.read_bytes()), original_marker)
        self.assertEqual(self.lock.stat().st_ino, original_lock)
        self.assertFalse(self.pending.exists())

    def test_recovery_refuses_unrecognized_state_without_writing(self):
        self.leave_recognized_partial_state()
        self.disable.write_bytes(b"unknown edit")
        pending = self.pending.read_bytes()
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            veto.recover_bastion_veto(self.home)
        self.assertEqual(self.disable.read_bytes(), b"unknown edit")
        self.assertEqual(self.pending.read_bytes(), pending)
        self.assertEqual(self.observe().flags, (None, None, None))

    def test_recovery_refuses_empty_corrupt_or_substituted_journal(self):
        self.leave_completed_postimage()
        recorded = self.pending.read_bytes()
        for invalid in (b"", b"{", recorded):
            with self.subTest(payload=invalid[:12]):
                replacement = self.authority / "fixture-replacement"
                replacement.write_bytes(invalid)
                replacement.chmod(0o600)
                replacement.replace(self.pending)
                with self.assertRaises((OSError, ValueError)):
                    veto.recover_bastion_veto(self.home)
                self.assertEqual(self.pending.read_bytes(), invalid)
                self.assertEqual(self.observe().flags, (None, None, None))

    def test_recovery_refuses_image_digest_mismatch_in_original_inode(self):
        self.leave_completed_postimage()
        record = json.loads(self.pending.read_bytes())
        record["after_sha256"] = "0" * 64
        changed = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        inode = self.pending.stat().st_ino
        self.pending.write_bytes(changed)
        self.assertEqual(self.pending.stat().st_ino, inode)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            veto.recover_bastion_veto(self.home)
        self.assertEqual(self.pending.read_bytes(), changed)
        self.assertEqual(self.observe().flags, (None, None, None))

    def test_writer_keeps_journal_when_lock_is_replaced_during_ready_sync(self):
        sync = veto._sync_lock_state
        retained = self.authority / "retained.lock"

        def replace_at_ready(fd, state):
            sync(fd, state)
            if state == veto.VETO_READY:
                self.lock.rename(retained)
                self.lock.write_bytes(state)
                self.lock.chmod(0o600)

        with (
            patch.object(veto, "_sync_lock_state", replace_at_ready),
            self.assertRaisesRegex(PermissionError, "lock changed"),
        ):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertTrue(self.pending.exists())
        with self.assertRaisesRegex(ValueError, "foreign"):
            veto.recover_bastion_veto(self.home)
        self.assertEqual(self.observe().flags, (None, None, None))

    def test_failed_restore_keeps_pending_and_unknown(self):
        self.leave_recognized_partial_state()
        pending = self.pending.read_bytes()
        with (
            patch.object(veto, "_write_entry", side_effect=OSError("fixture restore failure")),
            self.assertRaisesRegex(OSError, "restore failure"),
        ):
            veto.recover_bastion_veto(self.home)
        self.assertEqual(self.pending.read_bytes(), pending)
        self.assertEqual(self.observe().flags, (None, None, None))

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
                self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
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
        self.assertTrue(self.pending.is_file())
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)

    def test_pending_spans_all_durability_barriers(self):
        lock_inode = self.lock.stat().st_ino
        directories = {
            self.config.stat().st_ino: "config",
            self.authority.stat().st_ino: "authority",
        }
        fsync, replace, unlink = os.fsync, os.replace, os.unlink
        events = []

        def record_fsync(fd):
            inode = os.fstat(fd).st_ino
            if inode == lock_inode:
                events.append(os.pread(fd, 32, 0))
            else:
                events.append(("sync", directories.get(inode, "file")))
            fsync(fd)

        def record_rename(source, target, *, src_dir_fd, dst_dir_fd):
            self.assertEqual(src_dir_fd, dst_dir_fd)
            events.append(("rename", directories[os.fstat(dst_dir_fd).st_ino], target))
            replace(source, target, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        def record_unlink(name, *, dir_fd):
            events.append(("unlink", directories[os.fstat(dir_fd).st_ino], name))
            unlink(name, dir_fd=dir_fd)

        with (
            patch("os.fsync", record_fsync),
            patch("os.replace", record_rename),
            patch("os.unlink", record_unlink),
        ):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertEqual(
            events,
            [
                ("sync", "file"),
                ("rename", "authority", "veto.pending"),
                ("sync", "authority"),
                b"v1 changing\n",
                ("sync", "file"),
                ("rename", "config", "DISABLE"),
                ("sync", "config"),
                b"v1 ready\n",
                ("unlink", "authority", "veto.pending"),
                ("sync", "authority"),
            ],
        )

    def test_failed_pending_directory_sync_never_changes_the_veto(self):
        inode = self.authority.stat().st_ino
        fsync = os.fsync

        def fail_authority_sync(fd):
            if os.fstat(fd).st_ino == inode:
                raise OSError("authority sync failed")
            fsync(fd)

        with patch("os.fsync", fail_authority_sync), self.assertRaisesRegex(OSError, "authority sync failed"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertTrue(self.pending.is_file())
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)

    def test_terminal_ready_sync_and_recovery_write_failures_stay_unknown(self):
        self.disable.touch()
        inode = self.lock.stat().st_ino
        fsync, pwrite = os.fsync, os.pwrite
        ready_sync_failed = False

        def fail_ready(fd):
            nonlocal ready_sync_failed
            if os.fstat(fd).st_ino == inode and os.pread(fd, 32, 0) == b"v1 ready\n":
                ready_sync_failed = True
                raise OSError("ready sync failed")
            fsync(fd)

        def fail_restore(fd, payload, offset):
            if ready_sync_failed and os.fstat(fd).st_ino == inode and payload == b"v1 changing\n":
                raise OSError("restoration write failed")
            return pwrite(fd, payload, offset)

        with (
            patch("os.fsync", fail_ready),
            patch("os.pwrite", fail_restore),
            self.assertRaisesRegex(OSError, "ready sync failed"),
        ):
            veto.write_bastion_veto(self.home, disabled=False)
        self.assertTrue(ready_sync_failed)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertTrue(self.pending.is_file())
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)

    def test_terminal_interruption_after_ready_write_stays_unknown(self):
        self.disable.touch()
        inode = self.lock.stat().st_ino
        fsync = os.fsync

        def interrupt_ready(fd):
            if os.fstat(fd).st_ino == inode and os.pread(fd, 32, 0) == b"v1 ready\n":
                raise KeyboardInterrupt
            fsync(fd)

        with patch("os.fsync", interrupt_ready), self.assertRaises(KeyboardInterrupt):
            veto.write_bastion_veto(self.home, disabled=False)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertTrue(self.pending.is_file())
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)

    def test_pending_entry_cannot_turn_confirmed_veto_history_into_live_clear(self):
        self.disable.touch()
        previous = self.observe()
        self.assertEqual(previous.flags, (True, False, False))
        self.pending.touch(mode=0o600)
        self.disable.unlink()

        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)
        self.assertEqual(previous.flags, (True, False, False))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertTrue(self.pending.is_file())
        self.assertFalse(self.disable.exists())
        self.pending.unlink()
        self.assertEqual(self.observe().flags, (False, False, False))

    def test_pending_removal_failure_keeps_the_current_veto_unknown(self):
        self.disable.touch()
        unlink = os.unlink

        def fail_pending_removal(path, **kwargs):
            if path == "veto.pending":
                raise OSError("pending removal failed")
            return unlink(path, **kwargs)

        with patch("os.unlink", fail_pending_removal), self.assertRaisesRegex(OSError, "pending removal failed"):
            veto.write_bastion_veto(self.home, disabled=False)
        self.assertFalse(self.disable.exists())
        self.assertEqual(self.lock.read_bytes(), b"v1 ready\n")
        self.assertTrue(self.pending.is_file())
        self.assertEqual(self.observe(), wake.UNKNOWN_VETO)

    def test_pending_removal_sync_failure_exposes_only_durable_state(self):
        inode = self.authority.stat().st_ino
        fsync = os.fsync

        def fail_removal_sync(fd):
            if os.fstat(fd).st_ino == inode and not self.pending.exists():
                raise OSError("pending removal sync failed")
            fsync(fd)

        with patch("os.fsync", fail_removal_sync), self.assertRaisesRegex(OSError, "pending removal sync failed"):
            veto.write_bastion_veto(self.home, disabled=True)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.observe().flags, (True, False, False))
