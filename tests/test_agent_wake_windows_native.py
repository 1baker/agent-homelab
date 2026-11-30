"""Exercise the Win32 binding with fake DLL calls and retained fixture handles."""

import ctypes
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_homelab import agent_wake_windows_native as binding
from agent_homelab.agent_wake_windows_ntfs import JOURNAL_HEADER, NTFSIdentity
from agent_homelab.agent_wake_windows_proof_journal import WindowsProofJournal
from agent_homelab.agent_wake_windows_worker import WindowsSleepClearRoute

ROOT = 44
VOLUME = 101
OWNER = "S-1-5-21-100-200-300-4001"
PUBLICATION = {"generation": "1" * 32, "at": 110}
DACL = bytes([2, 0, 8, 0, 0, 0, 0, 0])


def output(pointer, value_type):
    return ctypes.cast(pointer, ctypes.POINTER(value_type)).contents


class FakeWin32:
    def __init__(self):
        self.objects = {
            "root": binding._Layout(VOLUME, b"r" * 16, "NTFS", True, False, 1),
            "parent": binding._Layout(VOLUME, b"p" * 16, "NTFS", True, False, 1),
            "private": binding._Layout(VOLUME, b"d" * 16, "NTFS", True, False, 1),
            "journal": binding._Layout(VOLUME, b"f" * 16, "NTFS", False, False, 1),
        }
        self.names = {
            ("root", "fixture"): "parent",
            ("parent", "proofs"): "private",
            ("private", "worker.log"): "journal",
        }
        self.canonical = {
            "root": "\\",
            "parent": r"\fixture",
            "private": r"\fixture\proofs",
            "journal": r"\fixture\proofs\worker.log",
        }
        self.enforce_directory_options = False
        self.handles = {ROOT: "root"}
        self.next_handle = ROOT + 1
        self.opens = []
        self.closed = []
        self.freed = []
        self.image = JOURNAL_HEADER
        self.durable = JOURNAL_HEADER
        self.position = 0
        self.locked = None
        self.lock_ok = True
        self.flush_ok = True
        self.writes = 0
        self.protected = True
        self.return_dacl = True
        self.dacl = ctypes.create_string_buffer(DACL)
        self.owner = ctypes.create_unicode_buffer(OWNER)
        self.descriptor = ctypes.create_string_buffer(24)
        self.libraries = {
            "ntdll.dll": SimpleNamespace(NtOpenFile=Mock(side_effect=self.open_file)),
            "advapi32.dll": SimpleNamespace(
                GetSecurityInfo=Mock(side_effect=self.security),
                GetSecurityDescriptorControl=Mock(side_effect=self.descriptor_control),
                IsValidSid=Mock(return_value=1),
                IsValidAcl=Mock(return_value=1),
                ConvertSidToStringSidW=Mock(side_effect=self.owner_text),
            ),
            "kernel32.dll": SimpleNamespace(
                CloseHandle=Mock(side_effect=self.close_handle),
                GetFileInformationByHandleEx=Mock(side_effect=self.file_info),
                GetVolumeInformationByHandleW=Mock(side_effect=self.volume_info),
                GetFinalPathNameByHandleW=Mock(side_effect=self.canonical_name),
                LocalFree=Mock(side_effect=self.free),
                LockFileEx=Mock(side_effect=self.lock_file),
                UnlockFileEx=Mock(side_effect=self.unlock_file),
                GetFileSizeEx=Mock(side_effect=self.size),
                SetFilePointerEx=Mock(side_effect=self.seek),
                ReadFile=Mock(side_effect=self.read),
                WriteFile=Mock(side_effect=self.write),
                FlushFileBuffers=Mock(side_effect=self.flush),
            ),
        }

    def load_library(self, name, *, use_last_error, winmode):
        assert use_last_error is True
        assert winmode == 0x800
        return self.libraries[name]

    def bind(self, *, directories=("fixture", "proofs"), journal_name="worker.log"):
        digest = sha256(DACL).digest()
        return binding.bind_windows_ntfs_proof_store(
            qualified_root=ROOT,
            directories=directories,
            journal_name=journal_name,
            directory_pin=NTFSIdentity(VOLUME, b"d" * 16, OWNER, digest),
            file_pin=NTFSIdentity(VOLUME, b"f" * 16, OWNER, digest),
            native=binding._Win32NtfsCalls(self.load_library),
        )

    def open_file(self, handle, access, attributes, io_status, share, options):
        attrs = output(attributes, binding._ObjectAttributes)
        assert attrs.length == ctypes.sizeof(binding._ObjectAttributes)
        assert attrs.attributes == 0x1040
        assert attrs.security_descriptor is None and attrs.security_qos is None
        name = attrs.name.contents
        assert name.max_length == name.length + 2
        label = ctypes.string_at(name.buffer, name.length).decode("utf-16-le")
        parent = self.handles[attrs.root]
        self.opens.append((parent, label, access, share, options))
        if self.enforce_directory_options and options & 1 and options & 0x00200000:
            return -1
        target = self.names.get((parent, label))
        if target is None:
            return -1
        self.handles[self.next_handle] = target
        output(handle, binding.HANDLE).value = self.next_handle
        output(io_status, binding._IoStatusBlock).information = 1
        self.next_handle += 1
        return 0

    def close_handle(self, handle):
        assert handle.value != ROOT
        del self.handles[handle.value]
        self.closed.append(handle.value)
        return 1

    def file_info(self, handle, cls, result, length):
        layout = self.objects[self.handles[handle]]
        if cls == 18:
            info = output(result, binding._FileIdInfo)
            info.volume_serial = layout.volume_serial
            info.file_id[:] = layout.file_id
        elif cls == 1:
            info = output(result, binding._FileStandardInfo)
            info.directory = layout.directory
            info.links = layout.links
        else:
            assert cls == 9
            info = output(result, binding._FileAttributeTagInfo)
            info.attributes = (0x10 if layout.directory else 0) | (0x400 if layout.reparse else 0)
        assert ctypes.sizeof(info) == length
        return 1

    def volume_info(self, handle, name, name_size, serial, maximum, flags, filesystem, length):
        assert (name, name_size, serial, maximum, flags) == (None, 0, None, None, None)
        assert length >= 5
        filesystem.value = self.objects[self.handles[handle]].filesystem
        return 1

    def canonical_name(self, handle, buffer, size, flags):
        assert flags == 4
        path = self.canonical.get(self.handles[handle])
        if path is None:
            return 0
        assert size > len(path)
        buffer.value = path
        return len(path.encode("utf-16-le")) // 2

    def security(self, handle, kind, flags, owner, group, dacl, sacl, descriptor):
        assert self.handles[handle] in ("private", "journal")
        assert (kind, flags, group, sacl) == (1, 5, None, None)
        output(owner, ctypes.c_void_p).value = ctypes.addressof(self.owner)
        output(descriptor, ctypes.c_void_p).value = ctypes.addressof(self.descriptor)
        if self.return_dacl:
            output(dacl, ctypes.c_void_p).value = ctypes.addressof(self.dacl)
        return 0

    def descriptor_control(self, descriptor, control, revision):
        assert descriptor.value == ctypes.addressof(self.descriptor)
        output(control, binding.WORD).value = 0x1004 if self.protected else 4
        output(revision, binding.DWORD).value = 1
        return 1

    def owner_text(self, owner, text):
        assert owner.value == ctypes.addressof(self.owner)
        output(text, ctypes.c_void_p).value = ctypes.addressof(self.owner)
        return 1

    def free(self, value):
        assert value.value in (ctypes.addressof(self.descriptor), ctypes.addressof(self.owner))
        self.freed.append(value.value)
        return None

    def lock_file(self, handle, flags, reserved, low, high, position):
        assert self.handles[handle] == "journal"
        assert (flags, reserved, low, high) == (3, 0, 0xFFFFFFFF, 0x7FFFFFFF)
        lock = output(position, binding._Overlapped)
        assert (lock.offset, lock.offset_high, lock.event) == (0, 0, None)
        if not self.lock_ok:
            return 0
        assert self.locked is None
        self.locked = handle
        return 1

    def unlock_file(self, handle, reserved, low, high, position):
        assert self.locked == handle
        assert (reserved, low, high) == (0, 0xFFFFFFFF, 0x7FFFFFFF)
        assert output(position, binding._Overlapped).offset == 0
        self.locked = None
        return 1

    def size(self, handle, size):
        assert self.locked == handle
        output(size, binding.LONG_LONG).value = len(self.image)
        return 1

    def seek(self, handle, offset, new, mode):
        assert self.locked == handle and mode == 0
        self.position = offset
        output(new, binding.LONG_LONG).value = offset
        return 1

    def read(self, handle, buffer, length, count, overlapped):
        assert self.locked == handle and overlapped is None
        payload = self.image[self.position : self.position + length]
        ctypes.memmove(buffer, payload, len(payload))
        output(count, binding.DWORD).value = len(payload)
        return 1

    def write(self, handle, buffer, length, count, overlapped):
        assert self.locked == handle and overlapped is None
        assert self.position == len(self.image)
        self.image += ctypes.string_at(buffer, length)
        output(count, binding.DWORD).value = length
        self.writes += 1
        return 1

    def flush(self, handle):
        assert self.locked == handle
        if not self.flush_ok:
            return 0
        self.durable = self.image
        return 1


def test_native_handle_calls_join_the_existing_journal_and_release_handle_custody():
    api = FakeWin32()
    with api.bind() as store:
        assert store.load() is None
        journal = WindowsProofJournal(store)
        journal.arm(PUBLICATION, action="sleep", published_boot_at=90)
        assert journal.snapshot()["state"] == "armed"
        assert api.durable == api.image and api.image.startswith(JOURNAL_HEADER)
        assert api.writes == 1
    assert api.handles == {ROOT: "root"}
    assert api.closed[-3:] == [47, 46, 45]
    assert len(api.freed) > 0
    with pytest.raises(OSError, match="binding is closed"):
        store.load()

    assert all(share == 3 for _, _, _, share, _ in api.opens)
    assert all(options in (0x21, 0x00200060) for _, _, _, _, options in api.opens)
    assert [record[1] for record in api.opens if record[2] & 0x40000000] == ["worker.log"]
    assert all((options & 0x41) in (1, 0x40) for _, _, _, _, options in api.opens)


@pytest.mark.parametrize("bad", ["..", "alternate:stream", "a/b", "X:\\journal", "end.", "dir\0name"])
def test_native_binding_rejects_nonleaf_components_before_opening(bad):
    api = FakeWin32()
    with pytest.raises(ValueError, match="binding operands"):
        with api.bind(directories=("fixture", bad)):
            pytest.fail("invalid relative component bound")
    assert api.opens == []


@pytest.mark.parametrize(
    ("role", "change"),
    [
        ("root", {"filesystem": "ReFS"}),
        ("parent", {"reparse": True}),
        ("private", {"volume_serial": 99}),
        ("journal", {"links": 2}),
        ("journal", {"file_id": b"q" * 16}),
    ],
)
def test_native_binding_refuses_layout_drift_and_releases_opened_handles(role, change):
    api = FakeWin32()
    api.objects[role] = replace(api.objects[role], **change)
    with pytest.raises(PermissionError):
        with api.bind():
            pytest.fail("unqualified retained object bound")
    assert api.handles == {ROOT: "root"}
    assert api.writes == 0


@pytest.mark.parametrize("failure", ["unprotected", "null-dacl", "owner"])
def test_native_binding_checks_exact_owner_and_protected_dacl(failure):
    api = FakeWin32()
    if failure == "unprotected":
        api.protected = False
    elif failure == "null-dacl":
        api.return_dacl = False
    else:
        api.owner.value = "S-1-5-21-999"
    with pytest.raises(PermissionError):
        with api.bind():
            pytest.fail("unqualified DACL or owner bound")
    assert ctypes.addressof(api.descriptor) in api.freed
    assert api.handles == {ROOT: "root"}
    assert api.writes == 0


def test_native_binding_rechecks_each_relative_name_before_state_access():
    api = FakeWin32()
    with api.bind() as store:
        api.objects["different"] = replace(api.objects["parent"], file_id=b"g" * 16)
        api.names[("root", "fixture")] = "different"
        with pytest.raises(PermissionError, match="child binding"):
            store.replace(None, b"would append")
    assert api.handles == {ROOT: "root"} and api.writes == 0


def test_native_call_failures_fence_lock_and_flush():
    api = FakeWin32()
    with api.bind() as store:
        api.lock_ok = False
        with pytest.raises(OSError, match="LockFileEx"):
            store.replace(None, b"would append")
        assert api.writes == 0
        api.lock_ok = True
        api.flush_ok = False
        with pytest.raises(OSError, match="FlushFileBuffers"):
            store.replace(None, b"unconfirmed")
        assert api.writes == 1 and api.durable == JOURNAL_HEADER
        assert api.locked is None
        api.flush_ok = True
        assert store.load() == b"unconfirmed"


def test_native_worker_factory_requires_owner_before_binding_reviewed_power_api(monkeypatch):
    api = FakeWin32()
    owner = Mock(return_value=False)
    cancel = Mock()
    power = Mock()
    power.register.return_value = cancel
    factory = Mock(return_value=power)
    monkeypatch.setattr(binding, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(binding, "verify_windows_owner", owner)
    monkeypatch.setattr(binding, "_WindowsPowerApi", factory)
    route = WindowsSleepClearRoute(
        r"C:\Windows\System32\wsl.exe", "Fixture", "fixture", "fixture.invalid", "/opt/clear", lambda: True
    )
    with api.bind() as store:
        with pytest.raises(PermissionError, match="owner is unqualified"):
            binding.bind_native_sleep_return_worker(store, expected_sid=OWNER, route=route)
        factory.assert_not_called()
        owner.return_value = True
        worker = binding.bind_native_sleep_return_worker(store, expected_sid=OWNER, route=route, read_clock=lambda: 110)
        worker.start_sleep(PUBLICATION, published_boot_at=90)
        assert WindowsProofJournal(store).snapshot()["state"] == "armed"
        assert worker.finish_sleep(timeout=0) is None
    factory.assert_called_once_with()
    power.register.assert_called_once()
    cancel.assert_called_once_with()
    assert all(call.args == (OWNER,) for call in owner.call_args_list)


def test_missing_existing_child_closes_the_retained_ancestors():
    api = FakeWin32()
    del api.names[("private", "worker.log")]
    with pytest.raises(OSError, match="child open failed"):
        with api.bind():
            pytest.fail("native binding treated missing file as fresh storage")
    assert api.closed == [46, 45]
    assert api.handles == {ROOT: "root"}
    assert api.writes == 0


def test_failed_live_metadata_read_stops_before_accessing_bytes():
    api = FakeWin32()
    info = api.libraries["kernel32.dll"].GetFileInformationByHandleEx
    with api.bind() as store:
        info.side_effect = None
        info.return_value = 0
        with pytest.raises(OSError, match="GetFileInformationByHandleEx"):
            store.replace(None, b"would append")
        assert api.writes == 0
        assert api.locked is None
    assert api.handles == {ROOT: "root"}


def test_native_factory_without_fake_is_closed_outside_windows(monkeypatch):
    monkeypatch.setattr(binding, "sys", SimpleNamespace(platform="linux"))
    with pytest.raises(OSError, match="requires Windows"):
        binding._Win32NtfsCalls()


def test_directory_open_options_work_with_the_documented_directory_contract():
    api = FakeWin32()
    api.enforce_directory_options = True
    with api.bind() as store:
        assert store.load() is None
    assert api.handles == {ROOT: "root"}


@pytest.mark.parametrize("role", ["directory", "file"])
def test_native_binding_rejects_a_same_object_short_name_alias(role):
    api = FakeWin32()
    if role == "directory":
        api.names[("root", "FIXTUR~1")] = "parent"
        bound = api.bind(directories=("FIXTUR~1", "proofs"))
    else:
        api.names[("private", "WORKER~1.LOG")] = "journal"
        bound = api.bind(journal_name="WORKER~1.LOG")
    with pytest.raises(PermissionError, match="child binding"):
        with bound:
            pytest.fail("a short-name alias bound to the exact same file ID")
    assert api.handles == {ROOT: "root"}
    assert api.writes == 0


def test_missing_normalized_name_refuses_state_access():
    api = FakeWin32()
    with api.bind() as store:
        del api.canonical["journal"]
        with pytest.raises(OSError, match="normalized NTFS handle name was unconfirmed"):
            store.replace(None, b"would append")
        assert api.writes == 0
    assert api.handles == {ROOT: "root"}
