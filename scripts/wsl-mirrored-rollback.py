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
    restore_wsl_config: Callable[[], bool]
    restore_firewall: Callable[[], bool]
    verify_restored_settings: Callable[[], bool]
    shutdown_wsl: Callable[[], bool]
    verify_recovered_baseline: Callable[[], bool]


def _record(reservation: Path, result: dict[str, str]) -> dict[str, str]:
    scratch = reservation / "result.tmp"
    try:
        with scratch.open("x", encoding="utf-8") as file:
            json.dump(result, file)
            file.flush()
            os.fsync(file.fileno())
        scratch.replace(reservation / "result.json")
    except OSError:
        return {"status": "manual_recovery_required", "stage": "receipt_unavailable"}
    return result


def supervise_rollback(
    state_root: Path,
    attempt: str,
    post_switch_verdict: str | None,
    operations: RecoveryOperations,
    *,
    armed_post_switch: bool,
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
    if post_switch_verdict == "retain_mirrored":
        if reservation.exists():
            return {"status": "manual_recovery_required", "stage": "prior_reservation"}
        return {"status": "retained", "stage": "post_switch_checks"}

    try:
        reservation.mkdir(mode=0o700)
    except FileExistsError:
        return {"status": "manual_recovery_required", "stage": "prior_reservation"}
    except OSError:
        return {"status": "manual_recovery_required", "stage": "reservation_unavailable"}

    steps = (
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
            return _record(reservation, {"status": "manual_recovery_required", "stage": stage})

    return _record(reservation, {"status": "rolled_back", "stage": "verify_recovered_baseline"})
