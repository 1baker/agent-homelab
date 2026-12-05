#!/usr/bin/env python3
"""Run one reviewed Windows-only recovery attempt from private owner custody."""

import argparse
import ctypes
import hashlib
import json
import os
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import NAMESPACE_OID, UUID, uuid4, uuid5

SCRIPTS = Path(__file__).resolve().parent
RECOVERY = runpy.run_path(str(SCRIPTS / "wsl-mirrored-recovery.py"))
BRIDGE = runpy.run_path(str(SCRIPTS / "wsl-mirrored-windows-bridge.py"))
PACKET = RECOVERY["PACKET"]
CHECKLIST = RECOVERY["CHECKLIST"]
OWNER_FIELDS = {
    "schema", "attempt", "owner_sid", "baseline_boot_utc", "packet_sha256",
    "scope_sha256", "collection_seconds", "recovery_proof_seconds",
    "config_alias", "config_target", "recovery_distro", "recovery_collector_sha256",
}


def native_system_directory():
    """Resolve System32 through the Windows API, before running PowerShell."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise ValueError("owner launcher requires native 64-bit Windows")
    kernel = ctypes.WinDLL("kernel32.dll", winmode=0x800)
    get_directory = kernel.GetSystemDirectoryW
    get_directory.argtypes = (ctypes.c_wchar_p, ctypes.c_uint)
    get_directory.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    size = get_directory(buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise ValueError("native Windows system directory unavailable")
    directory = Path(buffer.value)
    if not BRIDGE["native_powershell"](directory).is_file():
        raise ValueError("native Windows PowerShell unavailable")
    return directory


def read_owner(system_directory, *, run=subprocess.run):
    powershell = BRIDGE["native_powershell"](system_directory)
    result = run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-File",
         str(SCRIPTS / "Invoke-WslMirroredRecoveryStep.ps1"), "-Operation", "identify-owner"],
        capture_output=True, check=True, timeout=15,
        **BRIDGE["native_powershell_options"](system_directory),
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


def run_recovery_collector(source, challenge_path, timeout):
    """Run the reviewed collector bytes once in the current native interpreter."""
    with tempfile.TemporaryFile() as output:
        subprocess.run(
            [sys.executable, "-I", "-B", "-", str(challenge_path)], input=source,
            stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=True,
            cwd=challenge_path.parent,
        )
        output.seek(0)
        return CHECKLIST["load_object"](CHECKLIST["read_bounded"](output))


def launch(request_path, request_sha256, *, armed, system_directory, get_owner=read_owner,
           make_bridge=BRIDGE["make_windows_operations"], collect_recovery=run_recovery_collector,
           clock=time.time, monotonic=time.monotonic, pause=time.sleep):
    if not armed:
        return {"status": "not_armed", "stage": "admission"}
    request_path = Path(request_path)
    root = request_path.parent
    try:
        request = PACKET["_object"](PACKET["_reviewed_bytes"](request_path, request_sha256))
        if (
            set(request) != OWNER_FIELDS or type(request["schema"]) is not int or request["schema"] != 2
            or any(type(request[key]) is not int or not 1 <= request[key] <= 3600
                   for key in ("collection_seconds", "recovery_proof_seconds"))
        ):
            raise ValueError("invalid owner request")
        collector = PACKET["_reviewed_bytes"](root / "recovery-collector.py", request["recovery_collector_sha256"])
        distro = request["recovery_distro"]
        if not isinstance(distro, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", distro):
            raise ValueError("invalid recovery distro")
        identity = get_owner(system_directory)
        sid = identity["Sid"]
        if sid != request["owner_sid"]:
            raise ValueError("wrong Windows owner")
        baseline, old_time = _boot_id(sid, request["baseline_boot_utc"])
        post_boot, boot_time = _boot_id(sid, identity["BootUtc"])
        now = int(clock())
        profile = Path(identity["Profile"])
        alias = Path(request["config_alias"])
        target = Path(request["config_target"])
        if alias != profile / ".wslconfig" or not target.is_absolute():
            raise ValueError("wrong reviewed WSL config binding")
        state = root / "state"
        if not old_time < boot_time <= now or not profile.is_absolute() or not state.is_dir():
            raise ValueError("wrong Windows boot or owner path")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError):
        return {"status": "manual_recovery_required", "stage": "owner_request_refused"}

    def collect():
        now = int(clock())
        witness, _ = _private_report(root / "post-switch-witness.json")
        boot = None
        if (
            witness and witness.get("attempt") == request["attempt"]
            and witness.get("request_sha256") == request_sha256
            and witness.get("distro") == distro and type(witness.get("observed_at")) is int
            and boot_time <= witness["observed_at"] <= now
        ):
            boot = _guest_boot(witness, post_boot)
        report, evidence = _private_report(root / "post-switch.json")
        if (
            not report or report.get("windows_boot") != post_boot
            or report.get("request_sha256") != request_sha256 or report.get("distro") != distro
        ):
            evidence = None
        return boot, evidence, now

    guest_boot, evidence, now = collect()
    context = RECOVERY["RecoveryContext"](
        root / "packet.json", request["packet_sha256"], request["attempt"], baseline, post_boot,
        request["scope_sha256"], guest_boot, state, boot_time, boot_time + request["collection_seconds"], now,
        request_sha256,
    )
    with ExitStack() as cleanup:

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
                "ConfigPath": str(alias),
                "ConfigTargetPath": str(target),
                "RecoveryDistro": distro,
                "BackupPath": str(backup),
                "BackupSha256": hashlib.sha256(artifacts["config_backup"]).hexdigest(),
                "CandidateSha256": hashlib.sha256(artifacts["config_candidate"]).hexdigest(),
                "FirewallBaseline": before,
                "FirewallCandidate": after,
                "OwnedRules": sorted(after["PersistentStore"]["Rules"].keys() - before["PersistentStore"]["Rules"].keys()),
            }
            bridge = make_bridge(bound, system_directory=system_directory)
            shutdown_completed = None

            def shutdown():
                nonlocal shutdown_completed
                if bridge.shutdown_wsl() is not True:
                    return False
                shutdown_completed = monotonic()
                return True

            def recovered():
                deadline = shutdown_completed + request["recovery_proof_seconds"]
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return False
                boot_witness = CHECKLIST["load_object"](bridge.restart_wsl(remaining))
                elapsed = monotonic() - shutdown_completed
                boot = _guest_boot({"boot": boot_witness["Boot"], "windows_boot": post_boot}, post_boot)
                uptime = boot_witness.get("Uptime")
                if (
                    boot is None or boot == context.guest_boot or not isinstance(uptime, str)
                    or not re.fullmatch(r"[0-9]{1,12}\.[0-9]{2}", uptime)
                    or not float(uptime) <= elapsed <= request["recovery_proof_seconds"]
                ):
                    return False
                challenge = {
                    "nonce": str(uuid4()), "attempt": context.attempt, "windows_boot": post_boot,
                    "boot": boot, "scope_sha256": context.scope_sha256, "request_sha256": request_sha256,
                    "issued_at": int(clock()), "distro": distro,
                }
                # Only the owner-qualified collector can read this per-attempt handoff.
                challenge_path = state / context.attempt / "recovery-challenge.json"
                with challenge_path.open("x", encoding="utf-8") as stream:
                    json.dump(challenge, stream)
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return False
                proof = collect_recovery(collector, challenge_path, remaining)
                now = clock()
                if monotonic() > deadline or not isinstance(proof, dict) or any(
                    proof.get(key) != challenge[key] for key in ("nonce", "windows_boot", "request_sha256", "distro")
                ):
                    return False
                bounds = SimpleNamespace(
                    phase="baseline", boot=boot, attempt=context.attempt, scope_sha256=context.scope_sha256,
                    not_before=challenge["issued_at"], now=int(now),
                )
                return not CHECKLIST["evaluate"](bounds, proof)

            return RECOVERY["ROLLBACK"]["RecoveryOperations"](
                bridge.preflight, bridge.restore_wsl_config, bridge.restore_firewall,
                bridge.verify_restored_settings, shutdown, recovered,
            )

        try:
            for _ in range(request["collection_seconds"] + 1):
                result = RECOVERY["recover"](context, evidence, operations, armed_post_switch=True)
                if result["status"] != "awaiting_evidence":
                    return result
                pause(1)
                guest_boot, evidence, now = collect()
                context = replace(context, guest_boot=guest_boot, now=now)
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
    try:
        system_directory = native_system_directory() if args.arm_reviewed_attempt else None
        result = launch(
            args.request, args.request_sha256, armed=args.arm_reviewed_attempt,
            system_directory=system_directory,
        )
    except (OSError, ValueError):
        result = {"status": "manual_recovery_required", "stage": "native_system_path_refused"}
    print(json.dumps(result))
    return 0 if result["status"] in {"retained", "rolled_back", "awaiting_evidence"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
