"""Verify the current Windows process is the pinned limited console owner."""

import sys
from contextlib import contextmanager

TOKEN_QUERY = 0x0008
TOKEN_USER = 1
TOKEN_SESSION_ID = 12
TOKEN_ELEVATION_TYPE = 18
TOKEN_ELEVATION = 20
ELEVATION_DEFAULT = 1
ELEVATION_LIMITED = 3
NO_CONSOLE = 0xFFFFFFFF
TOKEN_USER_BYTES = 4096


def _bind(library, name, result_type, *argument_types):
    function = getattr(library, name)
    function.restype = result_type
    function.argtypes = argument_types
    return function


class _WindowsTokenApi:
    def __init__(self):
        import ctypes
        from ctypes import wintypes

        class SidAndAttributes(ctypes.Structure):
            _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]

        self._ctypes = ctypes
        self._dword = wintypes.DWORD
        self._handle = wintypes.HANDLE
        self._sid_and_attributes = SidAndAttributes
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        security = ctypes.WinDLL("advapi32.dll", use_last_error=True)
        dword_pointer = ctypes.POINTER(wintypes.DWORD)
        self.active_console_session = _bind(kernel, "WTSGetActiveConsoleSessionId", wintypes.DWORD)
        self._current_process = _bind(kernel, "GetCurrentProcess", wintypes.HANDLE)
        self._current_pid = _bind(kernel, "GetCurrentProcessId", wintypes.DWORD)
        self._process_session = _bind(kernel, "ProcessIdToSessionId", wintypes.BOOL, wintypes.DWORD, dword_pointer)
        self._close_handle = _bind(kernel, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
        self._local_free = _bind(kernel, "LocalFree", ctypes.c_void_p, ctypes.c_void_p)
        self._open_token = _bind(
            security,
            "OpenProcessToken",
            wintypes.BOOL,
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        )
        self._token_info = _bind(
            security,
            "GetTokenInformation",
            wintypes.BOOL,
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            dword_pointer,
        )
        self._sid_string = _bind(
            security, "ConvertSidToStringSidW", wintypes.BOOL, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
        )

    @contextmanager
    def current_process_token(self):
        token = self._handle()
        if not self._open_token(self._current_process(), TOKEN_QUERY, self._ctypes.byref(token)) or not token.value:
            raise self._ctypes.WinError()
        try:
            yield token
        finally:
            if not self._close_handle(token):
                raise self._ctypes.WinError()

    def _read_token_info(self, token, field, buffer):
        count = self._dword()
        size = self._ctypes.sizeof(buffer)
        if not self._token_info(token, field, self._ctypes.byref(buffer), size, self._ctypes.byref(count)):
            raise self._ctypes.WinError()
        if not 0 < count.value <= size:
            raise OSError("incomplete Windows token information")
        return count.value

    def token_sid(self, token):
        buffer = self._ctypes.create_string_buffer(TOKEN_USER_BYTES)
        count = self._read_token_info(token, TOKEN_USER, buffer)
        header_bytes = self._ctypes.sizeof(self._sid_and_attributes)
        if count < header_bytes:
            raise OSError("incomplete Windows token user")
        sid = self._sid_and_attributes.from_buffer_copy(buffer).sid
        start = self._ctypes.addressof(buffer)
        if sid is None or not start + header_bytes <= sid <= start + count - 8:
            raise OSError("invalid Windows token SID")
        subauthorities = self._ctypes.c_ubyte.from_buffer(buffer, sid - start + 1).value
        if sid + 8 + 4 * subauthorities > start + count:
            raise OSError("incomplete Windows token SID")

        text = self._ctypes.c_void_p()
        if not self._sid_string(sid, self._ctypes.byref(text)) or not text.value:
            raise self._ctypes.WinError()
        try:
            return self._ctypes.wstring_at(text.value)
        finally:
            if self._local_free(text):
                raise self._ctypes.WinError()

    def _token_dword(self, token, field):
        value = self._dword()
        if self._read_token_info(token, field, value) != self._ctypes.sizeof(value):
            raise OSError("incomplete Windows token field")
        return value.value

    def token_is_elevated(self, token):
        return self._token_dword(token, TOKEN_ELEVATION) != 0

    def token_elevation_type(self, token):
        return self._token_dword(token, TOKEN_ELEVATION_TYPE)

    def token_session(self, token):
        return self._token_dword(token, TOKEN_SESSION_ID)

    def current_process_session(self):
        session = self._dword()
        if not self._process_session(self._current_pid(), self._ctypes.byref(session)):
            raise self._ctypes.WinError()
        return session.value


def verify_windows_owner(expected_sid, *, api=None):
    """Return true only for a fresh matching, non-elevated console identity."""
    if type(expected_sid) is not str or not expected_sid:
        return False
    try:
        if api is None:
            if sys.platform != "win32":
                return False
            api = _WindowsTokenApi()
        console_before = api.active_console_session()
        if type(console_before) is not int or not 0 < console_before < NO_CONSOLE:
            return False
        with api.current_process_token() as token:
            sid = api.token_sid(token)
            elevated = api.token_is_elevated(token)
            elevation_type = api.token_elevation_type(token)
            token_session = api.token_session(token)
            process_session = api.current_process_session()
        console_after = api.active_console_session()
        return (
            type(sid) is str
            and sid == expected_sid
            and elevated is False
            and type(elevation_type) is int
            and elevation_type in {ELEVATION_DEFAULT, ELEVATION_LIMITED}
            and type(token_session) is int
            and type(process_session) is int
            and type(console_after) is int
            and token_session == process_session == console_before == console_after
        )
    except Exception:
        # A failed identity query cannot qualify the worker.
        return False
