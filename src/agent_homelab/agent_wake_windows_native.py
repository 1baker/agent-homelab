"""Bind the reviewed Windows proof worker to retained, qualified native handles."""

import ctypes
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from threading import RLock

from .agent_wake_windows_identity import _bind, verify_windows_owner
from .agent_wake_windows_input import _epoch_seconds
from .agent_wake_windows_ntfs import _FRAME_BYTES, NTFSHandleInfo, NTFSIdentity, WindowsNTFSProofStore
from .agent_wake_windows_power import _WindowsPowerApi
from .agent_wake_windows_worker import WindowsSleepReturnWorker

DWORD = ctypes.c_uint32
WORD = ctypes.c_uint16
BOOL = ctypes.c_int32
HANDLE = ctypes.c_void_p
POINTER = ctypes.POINTER
LONG_LONG = ctypes.c_int64
WIN32_SYSTEM32 = 0x00000800
FILE_STANDARD_INFO = 1
FILE_ATTRIBUTE_TAG_INFO = 9
FILE_ID_INFO = 18
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_DEVICE = 0x40
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_TRAVERSE = 0x0020
FILE_READ_ATTRIBUTES = 0x0080
READ_CONTROL = 0x00020000
SYNCHRONIZE = 0x00100000
FILE_SHARE_READ = 0x0001
FILE_SHARE_WRITE = 0x0002
FILE_DIRECTORY_FILE = 0x00000001
FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_OPEN_REPARSE_POINT = 0x00200000
OBJ_CASE_INSENSITIVE = 0x00000040
OBJ_DONT_REPARSE = 0x00001000
LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
SE_DACL_PRESENT = 0x0004
SE_DACL_PROTECTED = 0x1000
MAX_FILE_BYTES = 2**63 - 1
MAX_PATH_CHARS = 32768
VOLUME_NAME_NONE = 4  # Request the normalized, volume-relative name.
INVALID_HANDLE = HANDLE(-1).value


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", WORD), ("max_length", WORD), ("buffer", ctypes.c_void_p)]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("length", DWORD),
        ("root", HANDLE),
        ("name", POINTER(_UnicodeString)),
        ("attributes", DWORD),
        ("security_descriptor", ctypes.c_void_p),
        ("security_qos", ctypes.c_void_p),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("status_or_pointer", ctypes.c_void_p), ("information", ctypes.c_size_t)]


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("internal", ctypes.c_size_t),
        ("internal_high", ctypes.c_size_t),
        ("offset", DWORD),
        ("offset_high", DWORD),
        ("event", HANDLE),
    ]


class _FileStandardInfo(ctypes.Structure):
    _fields_ = [
        ("allocation_size", LONG_LONG),
        ("end_of_file", LONG_LONG),
        ("links", DWORD),
        ("delete_pending", ctypes.c_ubyte),
        ("directory", ctypes.c_ubyte),
    ]


class _FileAttributeTagInfo(ctypes.Structure):
    _fields_ = [("attributes", DWORD), ("reparse_tag", DWORD)]


class _FileIdInfo(ctypes.Structure):
    _fields_ = [("volume_serial", ctypes.c_uint64), ("file_id", ctypes.c_ubyte * 16)]


class _AclHeader(ctypes.Structure):
    _fields_ = [
        ("revision", ctypes.c_ubyte),
        ("reserved", ctypes.c_ubyte),
        ("size", WORD),
        ("ace_count", WORD),
        ("reserved2", WORD),
    ]


@dataclass(frozen=True)
class _Layout:
    volume_serial: int
    file_id: bytes
    filesystem: str
    directory: bool
    reparse: bool
    links: int


def _positive(result, operation):
    if not isinstance(result, int) or result == 0:
        raise OSError(f"Windows {operation} failed")


def _valid_handle(handle):
    return type(handle) is int and 0 < handle < INVALID_HANDLE


def _valid_component(name):
    return (
        type(name) is str
        and 0 < len(name) <= 255
        and not name.endswith((".", " "))
        and all(ord(char) >= 32 and char not in '\\/:<>"|?*' for char in name)
        and len(name.encode("utf-16-le")) <= 510
    )


class _Win32NtfsCalls:
    def __init__(self, load_library=None):
        if load_library is None:
            if sys.platform != "win32":
                raise OSError("native NTFS binding requires Windows")
            load_library = ctypes.WinDLL
        kernel = load_library("kernel32.dll", use_last_error=True, winmode=WIN32_SYSTEM32)
        security = load_library("advapi32.dll", use_last_error=True, winmode=WIN32_SYSTEM32)
        ntdll = load_library("ntdll.dll", use_last_error=True, winmode=WIN32_SYSTEM32)
        ptr = ctypes.c_void_p
        self._open = _bind(
            ntdll,
            "NtOpenFile",
            ctypes.c_int32,
            POINTER(HANDLE),
            DWORD,
            POINTER(_ObjectAttributes),
            POINTER(_IoStatusBlock),
            DWORD,
            DWORD,
        )
        self._close = _bind(kernel, "CloseHandle", BOOL, HANDLE)
        self._info = _bind(kernel, "GetFileInformationByHandleEx", BOOL, HANDLE, DWORD, ptr, DWORD)
        self._final_path = _bind(kernel, "GetFinalPathNameByHandleW", DWORD, HANDLE, ptr, DWORD, DWORD)
        self._volume = _bind(
            kernel, "GetVolumeInformationByHandleW", BOOL, HANDLE, ptr, DWORD, ptr, ptr, ptr, ptr, DWORD
        )
        self._security = _bind(
            security,
            "GetSecurityInfo",
            DWORD,
            HANDLE,
            DWORD,
            DWORD,
            POINTER(ptr),
            ptr,
            POINTER(ptr),
            ptr,
            POINTER(ptr),
        )
        self._descriptor_control = _bind(
            security, "GetSecurityDescriptorControl", BOOL, ptr, POINTER(WORD), POINTER(DWORD)
        )
        self._valid_sid = _bind(security, "IsValidSid", BOOL, ptr)
        self._valid_acl = _bind(security, "IsValidAcl", BOOL, ptr)
        self._sid_text = _bind(security, "ConvertSidToStringSidW", BOOL, ptr, POINTER(ptr))
        self._free = _bind(kernel, "LocalFree", ptr, ptr)
        self._lock_file = _bind(kernel, "LockFileEx", BOOL, HANDLE, DWORD, DWORD, DWORD, DWORD, POINTER(_Overlapped))
        self._unlock_file = _bind(kernel, "UnlockFileEx", BOOL, HANDLE, DWORD, DWORD, DWORD, POINTER(_Overlapped))
        self._size = _bind(kernel, "GetFileSizeEx", BOOL, HANDLE, POINTER(LONG_LONG))
        self._seek = _bind(kernel, "SetFilePointerEx", BOOL, HANDLE, LONG_LONG, POINTER(LONG_LONG), DWORD)
        self._read = _bind(kernel, "ReadFile", BOOL, HANDLE, ptr, DWORD, POINTER(DWORD), ptr)
        self._write = _bind(kernel, "WriteFile", BOOL, HANDLE, ptr, DWORD, POINTER(DWORD), ptr)
        self._flush = _bind(kernel, "FlushFileBuffers", BOOL, HANDLE)

    @contextmanager
    def open_relative(self, parent, component, *, directory, writable=False):
        if not _valid_handle(parent) or not _valid_component(component) or (directory and writable):
            raise ValueError("invalid retained NTFS child open")
        encoded = component.encode("utf-16-le")
        name_bytes = ctypes.create_string_buffer(encoded + b"\0\0", len(encoded) + 2)
        name = _UnicodeString(len(encoded), len(name_bytes), ctypes.addressof(name_bytes))
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent,
            ctypes.pointer(name),
            OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            None,
            None,
        )
        handle = HANDLE()
        status = _IoStatusBlock()
        access = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        if directory:
            access |= FILE_TRAVERSE
        elif writable:
            access |= GENERIC_READ | GENERIC_WRITE
        kind = FILE_DIRECTORY_FILE if directory else FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT
        result = self._open(
            ctypes.byref(handle),
            access,
            ctypes.byref(attributes),
            ctypes.byref(status),
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            kind | FILE_SYNCHRONOUS_IO_NONALERT,
        )
        if not _valid_handle(handle.value):
            raise OSError("Windows retained NTFS child open failed")
        try:
            if result != 0:
                raise OSError("Windows existing NTFS child open was unconfirmed")
            yield handle.value
        finally:
            _positive(self._close(handle), "CloseHandle")

    def _information(self, handle, information_class, value):
        _positive(
            self._info(handle, information_class, ctypes.byref(value), ctypes.sizeof(value)),
            "GetFileInformationByHandleEx",
        )
        return value

    def layout(self, handle):
        identity = self._information(handle, FILE_ID_INFO, _FileIdInfo())
        standard = self._information(handle, FILE_STANDARD_INFO, _FileStandardInfo())
        tag = self._information(handle, FILE_ATTRIBUTE_TAG_INFO, _FileAttributeTagInfo())
        fs = ctypes.create_unicode_buffer(32)
        _positive(self._volume(handle, None, 0, None, None, None, fs, len(fs)), "GetVolumeInformationByHandleW")
        directory = bool(tag.attributes & FILE_ATTRIBUTE_DIRECTORY)
        if standard.delete_pending or tag.attributes & FILE_ATTRIBUTE_DEVICE or standard.directory != int(directory):
            raise PermissionError("Windows NTFS object type or lifetime is unqualified")
        return _Layout(
            identity.volume_serial,
            bytes(identity.file_id),
            fs.value,
            directory,
            bool(tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT),
            standard.links,
        )

    def canonical_name(self, handle):
        buffer = ctypes.create_unicode_buffer(MAX_PATH_CHARS)
        length = self._final_path(handle, buffer, len(buffer), VOLUME_NAME_NONE)
        if not 0 < length < len(buffer):
            raise OSError("Windows normalized NTFS handle name was unconfirmed")
        path = buffer.value
        if not path.startswith("\\") or path.startswith("\\\\") or len(path.encode("utf-16-le")) != length * 2:
            raise OSError("Windows normalized NTFS handle name was invalid")
        return path

    def _free_local(self, value):
        if value.value and self._free(value):
            raise OSError("Windows LocalFree failed")

    def security(self, handle):
        owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        result = self._security(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        try:
            if result != 0 or not all(value.value for value in (owner, dacl, descriptor)):
                raise PermissionError("Windows NTFS owner or DACL query failed")
            control, revision = WORD(), DWORD()
            _positive(
                self._descriptor_control(descriptor, ctypes.byref(control), ctypes.byref(revision)),
                "GetSecurityDescriptorControl",
            )
            required = SE_DACL_PRESENT | SE_DACL_PROTECTED
            if control.value & required != required or not self._valid_sid(owner) or not self._valid_acl(dacl):
                raise PermissionError("Windows NTFS owner or protected DACL is unqualified")
            acl_size = _AclHeader.from_address(dacl.value).size
            if acl_size < ctypes.sizeof(_AclHeader):
                raise PermissionError("Windows NTFS DACL size is unqualified")
            sid = ctypes.c_void_p()
            try:
                _positive(self._sid_text(owner, ctypes.byref(sid)), "ConvertSidToStringSidW")
                if not sid.value:
                    raise PermissionError("Windows NTFS owner SID is missing")
                return ctypes.wstring_at(sid.value), sha256(ctypes.string_at(dacl.value, acl_size)).digest()
            finally:
                self._free_local(sid)
        finally:
            self._free_local(descriptor)

    @contextmanager
    def lock(self, handle):
        position = _Overlapped()
        low, high = 0xFFFFFFFF, 0x7FFFFFFF
        _positive(
            self._lock_file(
                handle, LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK, 0, low, high, ctypes.byref(position)
            ),
            "LockFileEx",
        )
        try:
            yield
        finally:
            _positive(self._unlock_file(handle, 0, low, high, ctypes.byref(position)), "UnlockFileEx")

    def size(self, handle):
        size = LONG_LONG()
        _positive(self._size(handle, ctypes.byref(size)), "GetFileSizeEx")
        return size.value

    def _position(self, handle, offset):
        actual = LONG_LONG()
        _positive(self._seek(handle, offset, ctypes.byref(actual), 0), "SetFilePointerEx")
        if actual.value != offset:
            raise OSError("Windows retained NTFS file position unconfirmed")

    def read_at(self, handle, offset, count):
        if not 0 < count <= _FRAME_BYTES or not 0 <= offset <= MAX_FILE_BYTES - count:
            raise ValueError("Windows retained NTFS read is outside the record bound")
        self._position(handle, offset)
        buffer, read = ctypes.create_string_buffer(count), DWORD()
        _positive(self._read(handle, buffer, count, ctypes.byref(read), None), "ReadFile")
        if read.value > count:
            raise OSError("Windows retained NTFS read count unconfirmed")
        return buffer.raw[: read.value]

    def write_at(self, handle, offset, data):
        if (
            type(data) is not bytes
            or not 0 < len(data) <= _FRAME_BYTES
            or not 0 <= offset <= MAX_FILE_BYTES - len(data)
            or self.size(handle) != offset
        ):
            raise ValueError("Windows retained NTFS write requires a bounded append")
        self._position(handle, offset)
        buffer, written = ctypes.create_string_buffer(data), DWORD()
        _positive(self._write(handle, buffer, len(data), ctypes.byref(written), None), "WriteFile")
        return written.value

    def flush(self, handle):
        _positive(self._flush(handle), "FlushFileBuffers")
        return True


def _require_layout(native, handle, volume_serial, *, directory):
    layout = native.layout(handle)
    if (
        type(layout) is not _Layout
        or layout.filesystem != "NTFS"
        or layout.volume_serial != volume_serial
        or type(layout.file_id) is not bytes
        or len(layout.file_id) != 16
        or not any(layout.file_id)
        or layout.directory is not directory
        or layout.reparse is not False
        or (not directory and layout.links != 1)
    ):
        raise PermissionError("Windows retained NTFS object layout is unqualified")
    return layout


class _RetainedJournalApi:
    def __init__(self, native, root, bindings, volume_serial):
        self._native = native
        self._root = root
        self._bindings = bindings
        self._volume_serial = volume_serial
        self._file = bindings[-1][1]
        self._directory = bindings[-2][1] if len(bindings) > 1 else root
        self._guard = RLock()
        self._active = True

    def close(self):
        with self._guard:
            self._active = False

    def _require_active(self):
        if not self._active:
            raise OSError("Windows retained NTFS binding is closed")

    def inspect(self, handle):
        with self._guard:
            self._require_active()
            directory = handle == self._directory
            if not directory and handle != self._file:
                raise PermissionError("Windows retained NTFS handle is outside the binding")
            layout = _require_layout(self._native, handle, self._volume_serial, directory=directory)
            sid, dacl = self._native.security(handle)
            return NTFSHandleInfo(
                NTFSIdentity(layout.volume_serial, layout.file_id, sid, dacl),
                layout.filesystem,
                "directory" if directory else "file",
                layout.reparse,
            )

    def is_fixed_child(self, directory, file):
        with self._guard:
            self._require_active()
            if (directory, file) != (self._directory, self._file):
                return False
            parent = self._root
            _require_layout(self._native, parent, self._volume_serial, directory=True)
            expected_name = self._native.canonical_name(parent).rstrip("\\")
            for label, held, is_dir in self._bindings:
                expected_name += "\\" + label
                original = _require_layout(self._native, held, self._volume_serial, directory=is_dir)
                if self._native.canonical_name(held) != expected_name:
                    return False
                with self._native.open_relative(parent, label, directory=is_dir) as current:
                    if (
                        _require_layout(self._native, current, self._volume_serial, directory=is_dir) != original
                        or self._native.canonical_name(current) != expected_name
                    ):
                        return False
                parent = held
            return True

    @contextmanager
    def lock(self, file):
        with self._guard:
            self._require_active()
            if file != self._file:
                raise PermissionError("Windows retained NTFS file is outside the binding")
            with self._native.lock(file):
                yield

    def size(self, file):
        return self._native.size(file)

    def read_at(self, file, offset, count):
        return self._native.read_at(file, offset, count)

    def write_at(self, file, offset, data):
        return self._native.write_at(file, offset, data)

    def flush(self, file):
        return self._native.flush(file)


@contextmanager
def bind_windows_ntfs_proof_store(*, qualified_root, directories, journal_name, directory_pin, file_pin, native=None):
    """Retain a journal relative to the caller's qualified, retained local NTFS root.

    The root handle stays owned by the caller and must remain valid throughout.
    The exact path components and two pins are supplied by host qualification.
    The binding opens existing objects only and closes its own handles on exit.
    """
    if (
        not _valid_handle(qualified_root)
        or type(directories) is not tuple
        or not all(_valid_component(part) for part in directories)
        or not _valid_component(journal_name)
        or type(directory_pin) is not NTFSIdentity
        or type(file_pin) is not NTFSIdentity
        or directory_pin.volume_serial != file_pin.volume_serial
    ):
        raise ValueError("invalid qualified Windows NTFS binding operands")
    if native is None:
        native = _Win32NtfsCalls()
    volume_serial = directory_pin.volume_serial
    with ExitStack() as stack:
        parent = qualified_root
        _require_layout(native, parent, volume_serial, directory=True)
        bindings = []
        for component in directories:
            handle = stack.enter_context(native.open_relative(parent, component, directory=True))
            _require_layout(native, handle, volume_serial, directory=True)
            bindings.append((component, handle, True))
            parent = handle
        file = stack.enter_context(native.open_relative(parent, journal_name, directory=False, writable=True))
        bindings.append((journal_name, file, False))
        api = _RetainedJournalApi(native, qualified_root, tuple(bindings), volume_serial)
        stack.callback(api.close)
        store = WindowsNTFSProofStore(api, directory=parent, file=file, directory_pin=directory_pin, file_pin=file_pin)
        store._verify_handles()
        yield store


def bind_native_sleep_return_worker(store, *, expected_sid, route, read_clock=_epoch_seconds):
    """Supply the existing native power API and current limited-owner check."""
    if sys.platform != "win32" or not verify_windows_owner(expected_sid):
        raise PermissionError("native Windows sleep worker owner is unqualified")
    return WindowsSleepReturnWorker(
        store, expected_sid=expected_sid, power_api=_WindowsPowerApi(), route=route, read_clock=read_clock
    )
