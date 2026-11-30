"""Exercise retained Windows handles, durable storage, and the merged proof journal offline."""

import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from threading import Barrier, Lock
from unittest.mock import Mock

import pytest

from agent_homelab.agent_wake import WAKE_RECORD_BYTES
from agent_homelab.agent_wake_windows_ntfs import JOURNAL_HEADER, NTFSHandleInfo, NTFSIdentity, WindowsNTFSProofStore
from agent_homelab.agent_wake_windows_proof_journal import WindowsProofJournal

OWNER_SID = "S-1-5-21-100-200-300-4001"
DIRECTORY_PIN = NTFSIdentity(101, b"d" * 16, OWNER_SID, b"a" * 32)
FILE_PIN = NTFSIdentity(101, b"f" * 16, OWNER_SID, b"b" * 32)
PUBLICATION = {"generation": "1" * 32, "at": 110}
PROOF = b'{"publication":{"generation":"' + b"1" * 32 + b'","at":110},"captured_at":114}\n'


class FakeWindows:
    def __init__(self, image=JOURNAL_HEADER):
        self.directory = object()
        self.file = object()
        self.information = {
            self.directory: NTFSHandleInfo(DIRECTORY_PIN, "NTFS", "directory", False),
            self.file: NTFSHandleInfo(FILE_PIN, "NTFS", "file", False),
        }
        self.image = image
        self.durable = image
        self.fixed_child = True
        self.retained_lock = Lock()
        self.locks = 0
        self.reads = 0
        self.writes = 0
        self.write_limit = None
        self.fail_flush_at = None

    def inspect(self, handle):
        return self.information[handle]

    def is_fixed_child(self, directory, file):
        assert directory is self.directory and file is self.file
        return self.fixed_child

    @contextmanager
    def lock(self, handle):
        assert handle is self.file
        with self.retained_lock:
            self.locks += 1
            yield

    def size(self, handle):
        assert handle is self.file and self.retained_lock.locked()
        return len(self.image)

    def read_at(self, handle, offset, count):
        assert handle is self.file and self.retained_lock.locked()
        self.reads += 1
        return self.image[offset : offset + count]

    def write_at(self, handle, offset, data):
        assert handle is self.file and self.retained_lock.locked()
        assert offset == len(self.image)
        self.writes += 1
        data = data[: self.write_limit]
        self.image += data
        return len(data)

    def flush(self, handle):
        assert handle is self.file and self.retained_lock.locked()
        if self.writes == self.fail_flush_at:
            return False
        self.durable = self.image
        return True

    def open(self):
        return WindowsNTFSProofStore(
            self, directory=self.directory, file=self.file, directory_pin=DIRECTORY_PIN, file_pin=FILE_PIN
        )


def test_retained_store_compares_exact_bytes_and_recovers_durable_image():
    api = FakeWindows()
    store = api.open()
    assert store.load() is None
    image = b"a" * WAKE_RECORD_BYTES
    assert store.replace(None, image) is True
    first = api.durable
    assert first.startswith(JOURNAL_HEADER)
    assert store.replace(None, b"stale") is False
    assert store.replace(image, b"replacement") is True
    assert api.durable.startswith(first)
    assert api.writes == 2
    assert FakeWindows(api.durable).open().load() == b"replacement"


@pytest.mark.parametrize(
    ("role", "change"),
    [
        ("directory", {"owner_sid": "S-1-5-21-999"}),
        ("file", {"owner_sid": "S-1-5-21-999"}),
        ("directory", {"dacl_sha256": b"x" * 32}),
        ("file", {"dacl_sha256": None}),
        ("directory", {"file_id": b"x" * 16}),
        ("file", {"file_id": b"x" * 16}),
        ("file", {"volume_serial": 202}),
    ],
)
def test_identity_drift_refuses_even_to_lock_or_access_journal(role, change):
    api = FakeWindows()
    handle = getattr(api, role)
    original = api.inspect(handle)
    api.information[handle] = replace(original, identity=replace(original.identity, **change))
    with pytest.raises(PermissionError, match="handle changed"):
        api.open().replace(None, b"would write")
    assert (api.locks, api.reads, api.writes) == (0, 0, 0)


@pytest.mark.parametrize(
    ("role", "change"),
    [
        ("directory", {"reparse": True}),
        ("file", {"reparse": True}),
        ("file", {"reparse": None}),
        ("file", {"filesystem": "ReFS"}),
        ("directory", {"kind": "file"}),
    ],
)
def test_unqualified_object_or_reparse_refuses_access(role, change):
    api = FakeWindows()
    handle = getattr(api, role)
    api.information[handle] = replace(api.inspect(handle), **change)
    with pytest.raises(PermissionError, match="handle changed"):
        api.open().load()
    assert (api.locks, api.reads, api.writes) == (0, 0, 0)


@pytest.mark.parametrize("child", [False, None, 1])
def test_child_identity_must_be_affirmative(child):
    api = FakeWindows()
    api.fixed_child = child
    with pytest.raises(PermissionError, match="child binding"):
        api.open().load()
    assert (api.locks, api.reads, api.writes) == (0, 0, 0)


def test_unconfirmed_windows_query_does_not_become_initial_absence(monkeypatch):
    api = FakeWindows()
    monkeypatch.setattr(api, "inspect", Mock(side_effect=OSError("fixture handle query failed")))
    with pytest.raises(OSError, match="handle query failed"):
        api.open().replace(None, b"would write")
    assert api.writes == 0


@pytest.mark.parametrize("role", ["directory", "file"])
def test_stale_compare_refuses_dacl_drift_during_terminal_read(monkeypatch, role):
    api = FakeWindows()
    store = api.open()
    assert store.replace(None, b"saved proof")
    before = api.durable
    handle = getattr(api, role)
    read = api.read_at

    def read_then_change_acl(file, offset, count):
        data = read(file, offset, count)
        if offset:
            observed = api.inspect(handle)
            api.information[handle] = replace(observed, identity=replace(observed.identity, dacl_sha256=b"x" * 32))
        return data

    monkeypatch.setattr(api, "read_at", read_then_change_acl)
    with pytest.raises(PermissionError, match="handle changed"):
        store.replace(b"stale proof", b"would append")
    assert api.writes == 1
    assert api.image == api.durable == before


def test_drift_during_flush_prevents_durable_success(monkeypatch):
    api = FakeWindows()
    flush = api.flush

    def flush_then_change_acl(handle):
        flushed = flush(handle)
        observed = api.inspect(api.directory)
        api.information[api.directory] = replace(observed, identity=replace(DIRECTORY_PIN, dacl_sha256=b"x" * 32))
        return flushed

    monkeypatch.setattr(api, "flush", flush_then_change_acl)
    with pytest.raises(PermissionError, match="handle changed"):
        api.open().replace(None, b"full image")
    assert api.writes == 1
    with pytest.raises(PermissionError, match="handle changed"):
        api.open().load()


@pytest.mark.parametrize("image", [b"", b"x" + JOURNAL_HEADER[1:], JOURNAL_HEADER + b"partial tail"])
def test_missing_preimage_and_bad_header_or_alignment_do_not_look_empty(image):
    api = FakeWindows(image)
    with pytest.raises(OSError, match="size|header or tail alignment"):
        api.open().replace(None, b"would write")
    assert api.image == image
    assert api.writes == 0


def test_partial_append_preserves_prefix_and_refuses_restart():
    api = FakeWindows()
    store = api.open()
    assert store.replace(None, b"saved proof")
    old = api.image
    api.write_limit = 8
    with pytest.raises(OSError, match="short .* append"):
        store.replace(b"saved proof", b"attempted")
    assert api.image.startswith(old)
    restarted = FakeWindows(api.image)
    with pytest.raises(OSError, match="tail alignment"):
        restarted.open().load()
    with pytest.raises(OSError, match="tail alignment"):
        restarted.open().replace(b"saved proof", b"attempted")
    assert api.writes == 2
    assert restarted.writes == 0


@pytest.mark.parametrize("damage", ["checksum", "position"])
def test_corrupt_or_repositioned_terminal_record_blocks_reopen(damage):
    api = FakeWindows()
    assert api.open().replace(None, b"saved proof")
    full = api.durable
    if damage == "checksum":
        damaged = full[:-1] + bytes([full[-1] ^ 1])
    else:
        damaged = full + full[len(JOURNAL_HEADER) :]
    recovered = FakeWindows(damaged)
    with pytest.raises(OSError, match="terminal record"):
        recovered.open().load()
    assert recovered.image == damaged
    assert recovered.writes == 0


def test_append_ack_requires_exact_readback(monkeypatch):
    different = FakeWindows()
    assert different.open().replace(None, b"different bytes")
    api = FakeWindows()
    write = api.write_at

    def wrong_write(handle, offset, data):
        different_frame = different.durable[len(JOURNAL_HEADER) :]
        assert len(data) == len(different_frame)
        return write(handle, offset, different_frame)

    monkeypatch.setattr(api, "write_at", wrong_write)
    with pytest.raises(OSError, match="readback mismatch"):
        api.open().replace(None, b"intended bytes")
    assert api.writes == 1
    assert api.durable == JOURNAL_HEADER


def test_two_competing_writers_share_one_durable_compare_and_replace():
    api = FakeWindows()
    barrier = Barrier(2)

    def write(image):
        store = api.open()
        assert store.load() is None
        barrier.wait(timeout=3)
        return store.replace(None, image)

    options = [b"first", b"second"]
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(write, options))
    assert sorted(results) == [False, True]
    assert api.writes == 1
    assert FakeWindows(api.durable).open().load() == options[results.index(True)]


def captured_journal(api):
    journal = WindowsProofJournal(api.open(), read_clock=lambda: 120)
    journal.arm(PUBLICATION, action="shutdown", published_boot_at=90)
    journal.capture(PROOF)
    return journal


def test_missing_attempt_flush_never_enters_writer_and_recovered_attempt_holds():
    api = FakeWindows()
    journal = captured_journal(api)
    api.fail_flush_at = 3
    send = Mock()
    with pytest.raises(OSError, match="flush unconfirmed"):
        journal.deliver(send)
    send.assert_not_called()
    assert api.image != api.durable
    reopened = WindowsProofJournal(FakeWindows(api.image).open(), read_clock=lambda: 120)
    assert reopened.snapshot()["state"] == "attempted"
    assert reopened.snapshot()["proof"] == json.loads(PROOF)
    with pytest.raises(ValueError, match="unattempted"):
        reopened.deliver(send)
    send.assert_not_called()


def test_lost_writer_result_keeps_attempt_and_proof_after_restart():
    api = FakeWindows()
    journal = captured_journal(api)

    def uncertain_writer(payload):
        recovered = WindowsProofJournal(FakeWindows(api.durable).open())
        assert recovered.snapshot()["state"] == "attempted"
        assert recovered.snapshot()["proof"] == json.loads(PROOF)
        assert payload == PROOF
        raise OSError("writer result lost")

    with pytest.raises(OSError, match="writer result lost"):
        journal.deliver(uncertain_writer)
    restarted = WindowsProofJournal(FakeWindows(api.durable).open(), read_clock=lambda: 120)
    with pytest.raises(ValueError, match="unattempted"):
        restarted.deliver(lambda proof: pytest.fail("the writer was entered again"))
    assert api.writes == 3
