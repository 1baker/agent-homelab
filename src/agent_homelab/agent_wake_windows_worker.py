"""Compose the reviewed Windows sleep-return proof components for one worker."""

from collections.abc import Callable
from dataclasses import dataclass
from threading import TIMEOUT_MAX, Lock

from .agent_wake_windows_input import WindowsReturnObserver, _epoch_seconds
from .agent_wake_windows_ntfs import WindowsNTFSProofStore
from .agent_wake_windows_power import WindowsPowerNotifications
from .agent_wake_windows_proof_journal import WindowsProofJournal
from .agent_wake_wsl_transport import bind_bastion_sleep_clear


@dataclass(frozen=True)
class WindowsSleepClearRoute:
    wsl_executable: str
    distribution: str
    linux_user: str
    bastion_alias: str
    remote_writer: str
    verify_limited_route: Callable[[], bool]


class WindowsSleepReturnWorker:
    """Observe one confirmed sleep publication and make at most one send attempt.

    The caller binds the already qualified store, retained owner, callback API
    and fixed writer route. It arms this worker before the sleep transition.
    Each attempt and its exact proof are preserved by the journal. Recreating
    the worker grants no ability to replay an existing registration or attempt.
    """

    def __init__(self, store, *, expected_sid, power_api, route, read_clock=_epoch_seconds):
        if type(store) is not WindowsNTFSProofStore or power_api is None or type(route) is not WindowsSleepClearRoute:
            raise ValueError("Windows sleep-return worker requires a bound store, callback API and fixed route")
        self._journal = WindowsProofJournal(store, read_clock=read_clock)
        self._sid = expected_sid
        self._power_api = power_api
        self._route = route
        self._clock = read_clock
        self._lock = Lock()
        self._notifications = None

    def start_sleep(self, publication, *, published_boot_at):
        """Persist the confirmed publication before registering Windows notifications."""
        with self._lock:
            if self._notifications is not None:
                raise ValueError("Windows sleep-return registration already active")
            observer = WindowsReturnObserver(
                publication,
                action="sleep",
                published_boot_at=published_boot_at,
                expected_sid=self._sid,
                read_clock=self._clock,
            )
            self._journal.arm(publication, action="sleep", published_boot_at=published_boot_at)
            notifications = WindowsPowerNotifications(observer, api=self._power_api, read_clock=self._clock)
            notifications.start()
            self._notifications = notifications

    def finish_sleep(self, *, timeout):
        """Drain a registered return, and deliver only its durably captured proof."""
        if type(timeout) not in (int, float) or not 0 <= timeout <= TIMEOUT_MAX:
            raise ValueError("Windows sleep-return wait requires a bounded timeout")
        with self._lock:
            notifications = self._notifications
            if notifications is None:
                raise ValueError("no active Windows sleep-return registration")
            self._notifications = None
            try:
                ready = notifications.wait(timeout)
            finally:
                proof = notifications.finish()
            if not ready or proof is None:
                return None
            self._journal.capture(proof)

            def clear(saved_proof):
                if saved_proof != proof:
                    raise OSError("Windows return proof changed before fixed writer entry")
                route = self._route
                send = bind_bastion_sleep_clear(
                    wsl_executable=route.wsl_executable,
                    distribution=route.distribution,
                    linux_user=route.linux_user,
                    bastion_alias=route.bastion_alias,
                    remote_writer=route.remote_writer,
                    verify_limited_route=route.verify_limited_route,
                    proof=saved_proof,
                )
                return send()

            return self._journal.deliver(clear)
