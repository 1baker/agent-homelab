"""Construct fixed Windows rollback callbacks for the reviewed supervisor."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
MAX_BINDING_BYTES = 128 * 1024
COMMAND_TIMEOUT_SECONDS = 30
VERIFIED = b'{"status":"verified"}'


def native_powershell(system_directory):
    directory = Path(system_directory)
    if not directory.is_absolute():
        raise ValueError("expected an absolute Windows system directory")
    return directory / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def native_powershell_options(system_directory):
    directory = Path(system_directory)
    powershell = native_powershell(directory)
    return {
        "cwd": directory,
        "env": {
            "SystemRoot": str(directory.parent),
            "windir": str(directory.parent),
            "PATH": str(directory),
            "PSModulePath": str(powershell.parent / "Modules"),
        },
    }


def make_windows_operations(binding, *, system_directory, run=subprocess.run):
    """Bind a validated private packet to one native system directory."""
    powershell = native_powershell(system_directory)
    bridge = SCRIPTS / "Invoke-WslMirroredRecoveryStep.ps1"
    options = native_powershell_options(system_directory)
    body = json.dumps(binding, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    if len(body) > MAX_BINDING_BYTES:
        raise ValueError("private recovery binding is too large")

    def invoke(operation, timeout=COMMAND_TIMEOUT_SECONDS):
        if timeout <= 0:
            return b""
        try:
            result = run(
                [str(powershell), "-NoProfile", "-NonInteractive", "-File", str(bridge), "-Operation", operation],
                input=body, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=min(timeout, COMMAND_TIMEOUT_SECONDS), check=False, **options,
            )
        except (OSError, subprocess.SubprocessError):
            return b""
        return result.stdout.rstrip(b"\r\n") if result.returncode == 0 else b""

    return SimpleNamespace(
        preflight=lambda: invoke("preflight") == VERIFIED,
        restore_wsl_config=lambda: invoke("restore-config") == VERIFIED,
        restore_firewall=lambda: invoke("restore-firewall") == VERIFIED,
        verify_restored_settings=lambda: invoke("verify-settings") == VERIFIED,
        shutdown_wsl=lambda: invoke("shutdown-wsl") == VERIFIED,
        restart_wsl=lambda remaining: invoke("restart-wsl", remaining),
    )
