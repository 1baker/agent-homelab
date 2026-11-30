"""Bind Windows suspend and return notifications to one armed publication."""

import ctypes
import sys
from threading import Condition, Event, Lock

from .agent_wake_windows_identity import _bind
from .agent_wake_windows_input import PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, _epoch_seconds

DEVICE_NOTIFY_CALLBACK = 2
ERROR_SUCCESS = 0
ERROR_GEN_FAILURE = 31
_EVENT_CODES = (PBT_APMSUSPEND, PBT_APMRESUMESUSPEND)

_native_lock = Lock()
_native_registration = None


class _WindowsPowerApi:
    def __init__(self):
        dll = ctypes.WinDLL("PowrProf.dll", winmode=0x00000800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
        self._callback = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)

        class Subscription(ctypes.Structure):
            _fields_ = [("Callback", self._callback), ("Context", ctypes.c_void_p)]

        self._subscription = Subscription
        handle_pointer = ctypes.POINTER(ctypes.c_void_p)
        self._register = _bind(
            dll,
            "PowerRegisterSuspendResumeNotification",
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(Subscription),
            handle_pointer,
        )
        self._unregister = _bind(dll, "PowerUnregisterSuspendResumeNotification", ctypes.c_uint32, ctypes.c_void_p)

    def register(self, receive):
        global _native_registration

        callback = self._callback(lambda _context, code, _setting: receive(code))
        parameters = self._subscription(callback, None)
        handle = ctypes.c_void_p()
        with _native_lock:
            if _native_registration is not None:
                raise OSError("a Windows power registration already owns this worker")
            # Keep both ctypes objects alive even if this call or later cleanup is uncertain.
            _native_registration = (self, callback, parameters, handle)

        status = self._register(DEVICE_NOTIFY_CALLBACK, ctypes.byref(parameters), ctypes.byref(handle))
        if status != ERROR_SUCCESS and not handle.value:
            with _native_lock:
                _native_registration = None
        if status != ERROR_SUCCESS or not handle.value:
            raise OSError(status, "Windows power notification registration failed")

        def cancel():
            global _native_registration

            status = self._unregister(handle)
            if status != ERROR_SUCCESS:
                raise OSError(status, "Windows power notification cancellation failed")
            with _native_lock:
                _native_registration = None

        return cancel


class WindowsPowerNotifications:
    """One registration and one proof for an already bound sleep observer.

    The worker waits for the proof or a callback failure, then finishes the
    registration. Proof is released only after successful native cancellation.
    Only a fixed callback, OS time and the already armed observer are involved.
    """

    def __init__(self, observer, *, api=None, read_clock=_epoch_seconds):
        self._observer = observer
        self._api = api
        self._clock = read_clock
        self._ready = Event()
        self._lifecycle = Lock()
        self._guard = Condition()
        self._started = False
        self._active = False
        self._admitted = 0
        self._completed = 0
        self._cancel = None
        self._proof = None
        self._fault = False

    def start(self):
        with self._lifecycle:
            if self._started:
                raise RuntimeError("Windows power registration already started")
            self._started = True
            api = self._api
            if api is None:
                if sys.platform != "win32":
                    raise OSError("Windows power notifications require Windows")
                api = _WindowsPowerApi()
            self._cancel = api.register(self._receive)
            with self._guard:
                self._active = True

    def _receive(self, code):
        if code not in _EVENT_CODES:
            return ERROR_SUCCESS
        with self._guard:
            if not self._active or self._ready.is_set():
                return ERROR_SUCCESS
            position = self._admitted
            self._admitted += 1
        try:
            observed_at = self._clock()
        except BaseException:
            observed_at = None
        with self._guard:
            # Preserve entry order even if a later callback finishes timestamping first.
            self._guard.wait_for(lambda: self._completed == position)
        try:
            if self._ready.is_set():
                return ERROR_SUCCESS
            if observed_at is None:
                raise ValueError("Windows power notification time unavailable")
            self._proof = self._observer.power_event(code, observed_at)
            if self._proof is not None:
                self._ready.set()
            return ERROR_SUCCESS
        except BaseException:
            self._fault = True
            self._ready.set()
            return ERROR_GEN_FAILURE
        finally:
            with self._guard:
                self._completed += 1
                self._guard.notify_all()

    def wait(self, timeout):
        """Report that a proof or callback failure is ready for finish()."""
        return self._ready.wait(timeout)

    def finish(self):
        """Drain the callback, cancel once and return the original proof, if any."""
        with self._lifecycle:
            cancel, self._cancel = self._cancel, None
            if cancel is None:
                return None
            with self._guard:
                self._active = False
                self._guard.wait_for(lambda: self._completed == self._admitted)
                proof, self._proof = self._proof, None
            # Release the callback guard before unregistering so late callbacks can return.
            cancel()
            if self._fault:
                raise OSError("Windows power notification callback failed")
            return proof
