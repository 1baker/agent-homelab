#!/usr/bin/env python3
"""Evaluate a bounded, owner-collected WSL cutover checklist offline."""

import argparse
import hashlib
import json
import re
import sys

MAX_EVIDENCE_BYTES = 128 * 1024
TARGET_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
TARGET_CLASSES = {"tailnet", "bastion", "private"}
EXPOSURE_SOURCES = {
    "approved_tailnet": "tailnet",
    "bastion": "bastion",
    "lan": None,
}
SHARED = {
    "listener_inventory", "windows_localhost", "agent_browser_health",
    "agent_browser_viewer", "aura_call_status", "pro_driver_idle",
    "stabletime_clock", "tab_identity_and_ops", "derpy_status",
    "bastion_management", "bastion_reverse_relays", "ollama_health",
    "registered_local_mcp",
}
REQUIRED = {
    "baseline": SHARED | {"rollback_rehearsal", "approved_access_matrix"},
    "post-switch": SHARED | {
        "effective_firewall", "tailnet_expected_access", "lan_private_denial",
        "bastion_expected_access_only",
    },
}
MODES = {"baseline": "nat", "post-switch": "mirrored"}
RESULTS = {
    "baseline": ("baseline_ready", "baseline_blocked"),
    "post-switch": ("retain_mirrored", "rollback_required"),
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def read_bounded(reader):
    data = reader.read(MAX_EVIDENCE_BYTES + 1)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError("oversized evidence")
    return data


def load_object(data):
    evidence = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(evidence, dict):
        raise ValueError("expected an evidence object")
    return evidence


def load_exposure_targets(path, scope_sha256):
    if path is None:
        raise ValueError("matrix path required")
    with open(path, "rb") as reader:
        raw = read_bounded(reader)
    return decode_exposure_targets(raw, scope_sha256)


def decode_exposure_targets(raw, scope_sha256):
    if hashlib.sha256(raw).hexdigest() != scope_sha256:
        raise ValueError("scope digest mismatch")
    matrix = load_object(raw)
    targets = matrix.get("targets")
    if (
        matrix.keys() != {"schema", "targets"}
        or type(matrix["schema"]) is not int
        or matrix["schema"] != 1
        or not isinstance(targets, dict)
        or any(not TARGET_ID.fullmatch(target) or not isinstance(lane, str) or lane not in TARGET_CLASSES
               for target, lane in targets.items())
        or set(targets.values()) != TARGET_CLASSES
    ):
        raise ValueError("matrix coverage or schema mismatch")
    return targets


def exposure_problems(observations, targets):
    if not isinstance(observations, dict) or observations.keys() != EXPOSURE_SOURCES.keys():
        return ["exposure_sources_missing_or_unexpected"]
    problems = []
    for source, allowed_lane in EXPOSURE_SOURCES.items():
        results = observations.get(source)
        if not isinstance(results, dict) or results.keys() != targets.keys():
            problems.append(f"exposure_target_coverage:{source}")
            continue
        for target, lane in targets.items():
            expected = "allow" if lane == allowed_lane else "deny"
            if results[target] != expected:
                problems.append(f"exposure_mismatch:{source}:{target}")
    return problems


def evaluate(args, evidence, *, exposure_bytes=None):
    expected = {
        "schema": 1, "phase": args.phase, "attempt": args.attempt,
        "boot": args.boot, "scope_sha256": args.scope_sha256,
        "network_mode": MODES[args.phase],
    }
    if type(evidence.get("schema")) is not int or any(
        evidence.get(key) != value for key, value in expected.items()
    ):
        return ["evidence_identity_or_mode_mismatch"]

    observed_at = evidence.get("observed_at")
    if type(observed_at) is not int or not args.not_before <= observed_at <= args.now:
        return ["evidence_outside_qualified_window"]

    checks = evidence.get("checks")
    if not isinstance(checks, dict):
        return ["checks_missing_or_invalid"]
    required = REQUIRED[args.phase]
    problems = []
    if checks.keys() - required:
        problems.append("unexpected_check")
    problems.extend(key for key in sorted(required) if checks.get(key) != "pass")
    if args.phase == "post-switch":
        try:
            if exposure_bytes is None:
                targets = load_exposure_targets(args.exposure_matrix, args.scope_sha256)
            else:
                targets = decode_exposure_targets(exposure_bytes, args.scope_sha256)
        except (ValueError, OSError, RecursionError):
            problems.append("exposure_matrix_unavailable_or_invalid")
        else:
            problems.extend(exposure_problems(evidence.get("exposure"), targets))
    return problems


def main(argv=None, *, reader=None, writer=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=REQUIRED)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--boot", required=True)
    parser.add_argument("--scope-sha256", required=True)
    parser.add_argument("--exposure-matrix")
    parser.add_argument("--not-before", type=int, required=True)
    parser.add_argument("--now", type=int, required=True)
    args = parser.parse_args(argv)
    reader = sys.stdin.buffer if reader is None else reader
    writer = sys.stdout if writer is None else writer

    if args.not_before < 0 or args.now < args.not_before or not re.fullmatch(
        r"[0-9a-f]{64}", args.scope_sha256
    ):
        problems = ["invalid_supervisor_binding"]
    else:
        try:
            problems = evaluate(args, load_object(read_bounded(reader)))
        except (ValueError, OSError, RecursionError):
            problems = ["evidence_unavailable_or_invalid"]

    passed, failed = RESULTS[args.phase]
    print(json.dumps({"verdict": failed if problems else passed, "problems": problems}), file=writer)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
