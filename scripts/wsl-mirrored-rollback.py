#!/usr/bin/env python3
"""Once-only rollback sequencing for an independently running Windows host."""

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ATTEMPT_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")


@dataclass(frozen=True)
class RecoveryOperations:
    preflight: Callable[[], bool]
    restore_wsl_config: Callable[[], bool]
    restore_firewall: Callable[[], bool]
    verify_restored_settings: Callable[[], bool]
    shutdown_wsl: Callable[[], bool]
    verify_recovered_baseline: Callable[[], bool]


def _record(reservation: Path, binding: dict[str, str], result: dict[str, str]) -> dict[str, str]:
    scratch = reservation / "result.tmp"
    try:
        with scratch.open("x", encoding="utf-8") as file:
            json.dump({"binding": binding, "result": result}, file)
            file.flush()
            os.fsync(file.fileno())
        scratch.replace(reservation / "result.json")
    except OSError:
        return {"status": "manual_recovery_required", "stage": "receipt_unavailable"}
    return result


def _prior_outcome(reservation: Path, binding: dict[str, str]) -> dict[str, str]:
    try:
        with (reservation / "result.json").open("r", encoding="utf-8") as file:
            saved = json.loads(file.read(2048))
            receipt = saved.get("result") if isinstance(saved, dict) and saved.get("binding") == binding else None
    except (OSError, ValueError, RecursionError):
        receipt = None
    if receipt in (
        {"status": "retained", "stage": "post_switch_checks"},
        {"status": "rolled_back", "stage": "verify_recovered_baseline"},
    ):
        return receipt
    return {"status": "manual_recovery_required", "stage": "prior_reservation"}


def prior_recovery_outcome(state_root: Path, attempt: str, binding: dict[str, str]) -> dict[str, str] | None:
    """Report an existing reservation without dispatching any recovery work."""
    if not ATTEMPT_ID.fullmatch(attempt):
        raise ValueError("invalid recovery attempt")
    reservation = state_root / attempt
    return _prior_outcome(reservation, binding) if reservation.exists() else None


def supervise_rollback(
    state_root: Path,
    attempt: str,
    post_switch_verdict: str | None,
    operations: RecoveryOperations,
    *,
    armed_post_switch: bool,
    binding: dict[str, str],
) -> dict[str, str]:
    """Run only after the owner confirms the exact post-switch attempt.

    Callbacks are fixed by the qualified Windows launcher. They validate the
    reviewed backups and configuration, have bounded execution, and return
    True only with positive readback. The owner provisions a private state
    root on persistent Windows storage and reuses it for an attempt.
    """
    if not armed_post_switch or not ATTEMPT_ID.fullmatch(attempt):
        return {"status": "not_armed", "stage": "admission"}

    reservation = state_root / attempt
    try:
        reservation.mkdir(mode=0o700)
    except FileExistsError:
        return _prior_outcome(reservation, binding)
    except OSError:
        return {"status": "manual_recovery_required", "stage": "reservation_unavailable"}

    if post_switch_verdict == "retain_mirrored":
        return _record(reservation, binding, {"status": "retained", "stage": "post_switch_checks"})

    steps = (
        ("preflight", operations.preflight),
        ("restore_wsl_config", operations.restore_wsl_config),
        ("restore_firewall", operations.restore_firewall),
        ("verify_restored_settings", operations.verify_restored_settings),
        ("shutdown_wsl", operations.shutdown_wsl),
        ("verify_recovered_baseline", operations.verify_recovered_baseline),
    )
    for stage, action in steps:
        try:
            succeeded = action() is True
        except Exception:  # A callback may have changed state before it failed.
            succeeded = False
        if not succeeded:
            return _record(reservation, binding, {"status": "manual_recovery_required", "stage": stage})

    return _record(reservation, binding, {"status": "rolled_back", "stage": "verify_recovered_baseline"})
