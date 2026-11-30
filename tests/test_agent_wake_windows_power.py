import ctypes
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from agent_homelab import agent_wake_windows_input
from agent_homelab import agent_wake_windows_power as power

SUSPEND = agent_wake_windows_input.PBT_APMSUSPEND
AUTOMATIC = agent_wake_windows_input.PBT_APMRESUMEAUTOMATIC
PHYSICAL_RETURN = agent_wake_windows_input.PBT_APMRESUMESUSPEND


class FakePower:
    def __init__(self):
        self.callbacks = []
        self.cancels = 0
        self.fail_cancel = False
        self.fail_register = False

    def register(self, receive):
        self.callbacks.append(receive)
        if self.fail_register:
            raise OSError("fixture uncertain registration")

        def cancel():
            self.cancels += 1
            if self.fail_cancel:
                raise OSError("fixture uncertain cancellation")

        return cancel


@pytest.fixture
def clock(monkeypatch):
    current = [110]
    monkeypatch.setattr(agent_wake_windows_input, "verify_windows_owner", lambda sid: sid == "fixture-owner")
    return current


def observer(clock, symbol="1"):
    return agent_wake_windows_input.WindowsReturnObserver(
        {"generation": symbol * 32, "at": 100},
        action="sleep",
        published_boot_at=90,
        expected_sid="fixture-owner",
        read_clock=lambda: clock[0],
    )


def test_native_notifications_emit_bound_proof_only_after_cancel(clock):
    api = FakePower()
    owner = power.WindowsPowerNotifications(observer(clock), api=api, read_clock=lambda: clock[0])
    owner.start()
    callback = api.callbacks[0]
    assert callback(PHYSICAL_RETURN) == 0
    assert callback(SUSPEND) == 0
    assert callback(AUTOMATIC) == 0
    assert owner.wait(0) is False
    clock[0] = 112
    assert callback(PHYSICAL_RETURN) == 0
    assert owner.wait(0) is True
    assert api.cancels == 0
    assert json.loads(owner.finish()) == {
        "publication": {"generation": "1" * 32, "at": 100},
        "captured_at": 112,
    }
    assert api.cancels == 1
    assert owner.finish() is None
    with pytest.raises(RuntimeError, match="started"):
        owner.start()


def test_late_callback_cannot_move_to_successor_observer(clock):
    api = FakePower()
    first = power.WindowsPowerNotifications(observer(clock), api=api, read_clock=lambda: clock[0])
    first.start()
    old = api.callbacks[0]
    assert old(SUSPEND) == 0
    assert first.finish() is None

    second = power.WindowsPowerNotifications(observer(clock, "2"), api=api, read_clock=lambda: clock[0])
    second.start()
    new = api.callbacks[1]
    assert new(SUSPEND) == 0
    assert old(PHYSICAL_RETURN) == 0
    assert second.wait(0) is False
    assert new(PHYSICAL_RETURN) == 0
    assert json.loads(second.finish())["publication"]["generation"] == "2" * 32


def test_uncertain_cancellation_withholds_proof_and_is_never_retried(clock):
    api = FakePower()
    api.fail_cancel = True
    owner = power.WindowsPowerNotifications(observer(clock), api=api, read_clock=lambda: clock[0])
    owner.start()
    receive = api.callbacks[0]
    receive(SUSPEND)
    receive(PHYSICAL_RETURN)
    assert owner.wait(0) is True
    with pytest.raises(OSError, match="uncertain cancellation"):
        owner.finish()
    assert receive(PHYSICAL_RETURN) == 0
    assert owner.finish() is None
    assert api.cancels == 1


def test_failed_registration_disables_its_callback(clock):
    api = FakePower()
    api.fail_register = True
    owner = power.WindowsPowerNotifications(observer(clock), api=api, read_clock=lambda: clock[0])
    with pytest.raises(OSError, match="uncertain registration"):
        owner.start()
    api.callbacks[0](SUSPEND)
    api.callbacks[0](PHYSICAL_RETURN)
    assert owner.wait(0) is False
    assert owner.finish() is None


def test_callback_exception_withholds_result_after_confirmed_cancellation():
    api = FakePower()

    class BrokenObserver:
        def power_event(self, code, at):
            raise OSError("fixture token query failure")

    owner = power.WindowsPowerNotifications(BrokenObserver(), api=api, read_clock=lambda: 110)
    owner.start()
    assert api.callbacks[0](SUSPEND) == 31
    assert owner.wait(0) is True
    with pytest.raises(OSError, match="callback failed"):
        owner.finish()
    assert api.cancels == 1


def test_close_drains_an_entered_callback_before_cancel():
    api = FakePower()
    entered, release, closing = Event(), Event(), Event()

    class DelayedObserver:
        def power_event(self, code, at):
            entered.set()
            assert release.wait(2)
            return b"fixture-proof"

    owner = power.WindowsPowerNotifications(DelayedObserver(), api=api, read_clock=lambda: 110)
    owner.start()

    def finish():
        closing.set()
        return owner.finish()

    with ThreadPoolExecutor(max_workers=2) as threads:
        callback = threads.submit(api.callbacks[0], PHYSICAL_RETURN)
        assert entered.wait(2)
        completion = threads.submit(finish)
        assert closing.wait(2)
        assert api.cancels == 0
        release.set()
        assert callback.result(timeout=2) == 0
        assert completion.result(timeout=2) == b"fixture-proof"


def test_return_keeps_its_entry_time_while_an_earlier_callback_drains():
    api = FakePower()
    entered, release, stamped = Event(), Event(), Event()
    current = [110]

    def read_clock():
        at = current[0]
        if at == 111:
            stamped.set()
        return at

    class DelayedSuspend:
        def power_event(self, code, at):
            if code == SUSPEND:
                entered.set()
                assert release.wait(2)
                return None
            return str(at).encode("ascii")

    owner = power.WindowsPowerNotifications(DelayedSuspend(), api=api, read_clock=read_clock)
    owner.start()
    with ThreadPoolExecutor(max_workers=2) as threads:
        first = threads.submit(api.callbacks[0], SUSPEND)
        assert entered.wait(2)
        current[0] = 111
        second = threads.submit(api.callbacks[0], PHYSICAL_RETURN)
        assert stamped.wait(2)
        current[0] = 400
        release.set()
        assert first.result(timeout=2) == 0
        assert second.result(timeout=2) == 0
    assert owner.finish() == b"111"


class NativeFunction:
    def __init__(self, function):
        self.function = function

    def __call__(self, *args):
        return self.function(*args)


@pytest.fixture
def native_library(monkeypatch):
    class Library:
        def __init__(self):
            self.registrations = 0
            self.cancellations = []
            self.register_code = 0
            self.cancel_code = 0
            self.handle = 17
            self.PowerRegisterSuspendResumeNotification = NativeFunction(self.register)
            self.PowerUnregisterSuspendResumeNotification = NativeFunction(self.unregister)

        def register(self, flags, subscription, handle):
            assert flags == 2
            assert subscription._obj.Context is None
            assert subscription._obj.Callback(None, 18, None) == 0
            assert self.PowerRegisterSuspendResumeNotification.restype is ctypes.c_uint32
            assert self.PowerRegisterSuspendResumeNotification.argtypes[0] is ctypes.c_uint32
            self.registrations += 1
            handle._obj.value = self.handle
            return self.register_code

        def unregister(self, handle):
            self.cancellations.append(handle.value)
            return self.cancel_code

    library = Library()
    monkeypatch.setattr(power, "_native_registration", None)
    monkeypatch.setattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: library, raising=False)
    return library


def test_native_keeps_one_strong_registration_and_releases_on_confirmed_success(native_library):
    api = power._WindowsPowerApi()
    cancel = api.register(lambda code: 0)
    assert power._native_registration is not None
    with pytest.raises(OSError, match="already"):
        api.register(lambda code: 0)
    cancel()
    assert power._native_registration is None
    retry = api.register(lambda code: 0)
    retry()
    assert native_library.cancellations == [17, 17]


@pytest.mark.parametrize("phase", ["register", "cancel"])
def test_native_uncertainty_keeps_callback_and_fences_replacement(native_library, phase):
    api = power._WindowsPowerApi()
    if phase == "register":
        native_library.register_code = 31
        with pytest.raises(OSError, match="registration"):
            api.register(lambda code: 0)
    else:
        cancel = api.register(lambda code: 0)
        native_library.cancel_code = 31
        with pytest.raises(OSError, match="cancellation"):
            cancel()
    assert power._native_registration is not None
    with pytest.raises(OSError, match="already"):
        power._WindowsPowerApi().register(lambda code: 0)
    assert native_library.registrations == 1
