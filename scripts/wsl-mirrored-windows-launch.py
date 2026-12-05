#!/usr/bin/env python3
"""Run one reviewed Windows-only recovery attempt from private owner custody."""

import argparse
import hashlib
import json
import os
import runpy
import stat
import subprocess
import tempfile
import time
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import NAMESPACE_OID, UUID, uuid5

SCRIPTS = Path(__file__).resolve().parent
RECOVERY = runpy.run_path(str(SCRIPTS / "wsl-mirrored-recovery.py"))
BRIDGE = runpy.run_path(str(SCRIPTS / "wsl-mirrored-windows-bridge.py"))
PACKET = RECOVERY["PACKET"]
CHECKLIST = RECOVERY["CHECKLIST"]
OWNER_FIELDS = {
    "schema", "attempt", "owner_sid", "baseline_boot_utc", "packet_sha256",
    "scope_sha256", "collection_seconds", "recovery_proof_seconds",
}


def read_owner(system_root):
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    result = subprocess.run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-File",
         str(SCRIPTS / "Invoke-WslMirroredRecoveryStep.ps1"), "-Operation", "identify-owner"],
        capture_output=True, check=True, timeout=15,
    )
    return CHECKLIST["load_object"](result.stdout)


def _boot_id(sid, boot_utc):
    parsed = datetime.fromisoformat(boot_utc)
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("expected UTC Windows boot timestamp")
    return str(uuid5(NAMESPACE_OID, f"wsl-mirrored-windows:{sid}:{boot_utc}")), int(parsed.timestamp())


def _private_report(path):
    try:
        entry = path.lstat()
        if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or (
            getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            return None, None
        with path.open("rb") as stream:
            raw = CHECKLIST["read_bounded"](stream)
        return CHECKLIST["load_object"](raw), raw
    except (OSError, ValueError, RecursionError):
        return None, None


def _guest_boot(report, windows_boot):
    if not report or report.get("windows_boot") != windows_boot:
        return None
    try:
        boot = report["boot"]
        return boot if str(UUID(boot)) == boot else None
    except (TypeError, ValueError, AttributeError, KeyError):
        return None


def launch(request_path, request_sha256, *, armed, system_root, get_owner=read_owner,
           make_bridge=BRIDGE["make_windows_operations"], clock=time.time, pause=time.sleep):
    if not armed:
        return {"status": "not_armed", "stage": "admission"}
    request_path = Path(request_path)
    root = request_path.parent
    try:
        request = PACKET["_object"](PACKET["_reviewed_bytes"](request_path, request_sha256))
        if (
            set(request) != OWNER_FIELDS or type(request["schema"]) is not int or request["schema"] != 1
            or any(type(request[key]) is not int or not 1 <= request[key] <= 3600
                   for key in ("collection_seconds", "recovery_proof_seconds"))
        ):
            raise ValueError("invalid owner request")
        identity = get_owner(system_root)
        sid = identity["Sid"]
        if sid != request["owner_sid"]:
            raise ValueError("wrong Windows owner")
        baseline, old_time = _boot_id(sid, request["baseline_boot_utc"])
        post_boot, boot_time = _boot_id(sid, identity["BootUtc"])
        now = int(clock())
        profile = Path(identity["Profile"])
        state = root / "state"
        if not old_time < boot_time <= now or not profile.is_absolute() or not state.is_dir():
            raise ValueError("wrong Windows boot or owner path")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError):
        return {"status": "manual_recovery_required", "stage": "owner_request_refused"}

    report, evidence = _private_report(root / "post-switch.json")
    guest_boot = _guest_boot(report, post_boot)
    context = RECOVERY["RecoveryContext"](
        root / "packet.json", request["packet_sha256"], request["attempt"], baseline, post_boot,
        request["scope_sha256"], guest_boot, state, boot_time, boot_time + request["collection_seconds"], now,
    )
    with ExitStack() as cleanup:
        shutdown_started = None

        def recovered():
            proof_deadline = shutdown_started + request["recovery_proof_seconds"]
            for _ in range(request["recovery_proof_seconds"] + 1):
                if clock() > proof_deadline:
                    break
                proof, _ = _private_report(root / "recovered-baseline.json")
                recovered_boot = _guest_boot(proof, post_boot)
                if recovered_boot and recovered_boot != guest_boot:
                    bounds = SimpleNamespace(
                        phase="baseline", boot=recovered_boot, attempt=context.attempt,
                        scope_sha256=context.scope_sha256, not_before=shutdown_started, now=int(clock()),
                    )
                    if not CHECKLIST["evaluate"](bounds, proof):
                        return True
                pause(1)
            return False

        def operations(artifacts):
            before = PACKET["_object"](artifacts["firewall_baseline"])
            after = PACKET["_object"](artifacts["firewall_candidate"])
            scratch = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="verified-wsl-backup-", dir=state))
            backup = Path(scratch) / "verified-backup"
            backup.write_bytes(artifacts["config_backup"])
            bound = {
                "OwnerSid": sid,
                "BaselineBootUtc": request["baseline_boot_utc"],
                "PostSwitchBootUtc": identity["BootUtc"],
                "ConfigPath": str(profile / ".wslconfig"),
                "BackupPath": str(backup),
                "BackupSha256": hashlib.sha256(artifacts["config_backup"]).hexdigest(),
                "CandidateSha256": hashlib.sha256(artifacts["config_candidate"]).hexdigest(),
                "FirewallBaseline": before,
                "FirewallCandidate": after,
                "OwnedRules": sorted(after["PersistentStore"]["Rules"].keys() - before["PersistentStore"]["Rules"].keys()),
            }
            bridge = make_bridge(bound, recovered, system_root=system_root)

            def shutdown():
                nonlocal shutdown_started
                shutdown_started = int(clock())
                return bridge.shutdown_wsl()

            return RECOVERY["ROLLBACK"]["RecoveryOperations"](
                bridge.restore_wsl_config, bridge.restore_firewall, bridge.verify_restored_settings,
                shutdown, recovered,
            )

        try:
            for _ in range(request["collection_seconds"] + 1):
                result = RECOVERY["recover"](context, evidence, operations, armed_post_switch=True)
                if result["status"] != "awaiting_evidence":
                    return result
                pause(1)
                report, evidence = _private_report(root / "post-switch.json")
                guest_boot = _guest_boot(report, post_boot)
                context = replace(context, guest_boot=guest_boot, now=int(clock()))
            return {"status": "manual_recovery_required", "stage": "collection_clock_uncertain"}
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return {"status": "manual_recovery_required", "stage": "operation_binding_failed"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    parser.add_argument("--request-sha256", required=True)
    parser.add_argument("--arm-reviewed-attempt", action="store_true")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("run from the qualified Windows owner, outside WSL")
    result = launch(
        args.request, args.request_sha256, armed=args.arm_reviewed_attempt,
        system_root=Path(os.environ["SystemRoot"]),
    )
    print(json.dumps(result))
    return 0 if result["status"] in {"retained", "rolled_back", "awaiting_evidence"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
