"""Compose the reviewed packet, post-switch evidence and Windows rollback.

The owner launcher supplies trusted boot identities, the bounded collection
window and a factory for fixed Windows operations. This module does not
bind commands, launch a process, or claim that the launcher is installed.
"""

import configparser
import runpy
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
PACKET = runpy.run_path(str(SCRIPTS / "wsl-mirrored-recovery-packet.py"))
CHECKLIST = runpy.run_path(str(SCRIPTS / "wsl-mirrored-checklist.py"))
ROLLBACK = runpy.run_path(str(SCRIPTS / "wsl-mirrored-rollback.py"))


@dataclass(frozen=True)
class RecoveryContext:
    packet: Path
    packet_sha256: str
    attempt: str
    baseline_windows_boot: str
    post_switch_windows_boot: str
    scope_sha256: str
    guest_boot: str | None
    state_root: Path
    not_before: int
    deadline: int
    now: int
    request_sha256: str


def _post_switch_verdict(context, evidence, exposure_bytes):
    if not context.guest_boot or evidence is None:
        return None
    try:
        if len(evidence) > CHECKLIST["MAX_EVIDENCE_BYTES"]:
            return None
        report = CHECKLIST["load_object"](evidence)
    except (ValueError, RecursionError):
        return None
    args = SimpleNamespace(
        phase="post-switch",
        boot=context.guest_boot,
        attempt=context.attempt,
        scope_sha256=context.scope_sha256,
        not_before=context.not_before,
        now=min(context.now, context.deadline),
    )
    problems = CHECKLIST["evaluate"](args, report, exposure_bytes=exposure_bytes)
    if problems and problems[0] in {
        "evidence_identity_or_mode_mismatch", "evidence_outside_qualified_window", "checks_missing_or_invalid",
    }:
        return None
    return "rollback_required" if problems else "retain_mirrored"


def recover(context, evidence, make_operations, *, armed_post_switch):
    if not armed_post_switch:
        return {"status": "not_armed", "stage": "admission"}
    if not 0 <= context.not_before <= context.now or context.deadline <= context.not_before:
        return {"status": "manual_recovery_required", "stage": "collection_window"}
    try:
        artifacts = PACKET["validate_packet"](
            context.packet,
            context.packet_sha256,
            attempt=context.attempt,
            baseline_boot=context.baseline_windows_boot,
            post_switch_boot=context.post_switch_windows_boot,
            scope_sha256=context.scope_sha256,
        )
        CHECKLIST["decode_exposure_targets"](artifacts["exposure_matrix"], context.scope_sha256)
    except (ValueError, OSError, RecursionError, configparser.Error):
        return {"status": "manual_recovery_required", "stage": "packet_refused"}

    binding = {
        "request_sha256": context.request_sha256, "packet_sha256": context.packet_sha256,
        "windows_boot": context.post_switch_windows_boot,
    }
    prior = ROLLBACK["prior_recovery_outcome"](context.state_root, context.attempt, binding)
    if prior is not None:
        return prior

    verdict = _post_switch_verdict(context, evidence, artifacts["exposure_matrix"])
    if verdict is None and context.now < context.deadline:
        return {"status": "awaiting_evidence", "stage": "post_switch_checks"}

    # Factory only binds callbacks. The supervisor reserves before dispatch.
    operations = None if verdict == "retain_mirrored" else make_operations(artifacts)
    return ROLLBACK["supervise_rollback"](
        context.state_root, context.attempt, verdict, operations, armed_post_switch=True, binding=binding,
    )
