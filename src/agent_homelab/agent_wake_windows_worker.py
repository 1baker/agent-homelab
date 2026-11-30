"""Compose the reviewed Windows return-proof components for sleep and shutdown."""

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


def _deliver_proof(journal, route, proof):
    journal.capture(proof)

    def clear(saved_proof):
        if saved_proof != proof:
            raise OSError("Windows return proof changed before fixed writer entry")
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

    return journal.deliver(clear)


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
            return _deliver_proof(self._journal, self._route, proof)


@dataclass(frozen=True)
class WindowsShutdownIntent:
    """Pre-shutdown facts from the separately qualified shortcut binding."""

    deliberate_shortcut: bool
    shutdown_kind: str


@dataclass(frozen=True)
class WindowsShutdownReturnEvidence:
    """Already qualified current boot and console facts from the native binding."""

    boot_at: int
    logon_at: int
    boot_kind: str
    owner_sid: str
    session_kind: str
    sign_in_kind: str
    session_is_current: bool
    arso_excluded: bool
    autologon_excluded: bool


class WindowsShutdownReturnWorker:
    """Recover an armed full-shutdown proof only with positive current console evidence.

    The caller supplies the trusted shortcut intent and native evidence. This
    class neither collects OS evidence nor invokes a shutdown. Only this path
    should arm a shutdown record in its qualified journal.
    """

    def __init__(self, store, *, expected_sid, route, read_clock=_epoch_seconds):
        if (
            type(store) is not WindowsNTFSProofStore
            or type(route) is not WindowsSleepClearRoute
            or type(expected_sid) is not str
            or not expected_sid
        ):
            raise ValueError("Windows shutdown-return worker requires a bound store, owner and fixed route")
        self._journal = WindowsProofJournal(store, read_clock=read_clock)
        self._sid = expected_sid
        self._route = route
        self._clock = read_clock
        self._lock = Lock()

    def arm_shutdown(self, publication, *, published_boot_at, intent):
        """Persist the exact publication for the deliberate full-shutdown path."""
        if (
            type(intent) is not WindowsShutdownIntent
            or intent.deliberate_shortcut is not True
            or type(intent.shutdown_kind) is not str
            or intent.shutdown_kind != "full"
        ):
            raise ValueError("Windows shutdown return requires the deliberate full-shutdown shortcut")
        with self._lock:
            self._journal.arm(publication, action="shutdown", published_boot_at=published_boot_at)

    def finish_shutdown(self, evidence):
        """Recover the armed publication and act only on a qualified console return."""
        with self._lock:
            state = self._journal.snapshot()
            if state is None or state["action"] != "shutdown" or state["state"] != "armed":
                raise ValueError("Windows shutdown return requires an armed, unattempted shutdown publication")
            if (
                type(evidence) is not WindowsShutdownReturnEvidence
                or type(evidence.boot_kind) is not str
                or evidence.boot_kind != "full"
                or type(evidence.owner_sid) is not str
                or evidence.owner_sid != self._sid
                or type(evidence.session_kind) is not str
                or evidence.session_kind != "physical-console"
                or type(evidence.sign_in_kind) is not str
                or evidence.sign_in_kind != "explicit-authenticated"
                or evidence.session_is_current is not True
                or evidence.arso_excluded is not True
                or evidence.autologon_excluded is not True
            ):
                return None
            observer = WindowsReturnObserver(
                state["publication"],
                action="shutdown",
                published_boot_at=state["published_boot_at"],
                expected_sid=self._sid,
                read_clock=self._clock,
            )
            proof = observer.console_login(
                boot_at=evidence.boot_at, logon_at=evidence.logon_at, authenticated_console=True
            )
            if proof is None:
                return None
            return _deliver_proof(self._journal, self._route, proof)
