"""Construct fixed Windows rollback callbacks for the reviewed supervisor."""

import json
import runpy
import subprocess
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
OPERATIONS = runpy.run_path(str(SCRIPTS / "wsl-mirrored-rollback.py"))["RecoveryOperations"]
MAX_BINDING_BYTES = 128 * 1024
COMMAND_TIMEOUT_SECONDS = 30
VERIFIED = b'{"status":"verified"}'


def make_windows_operations(binding, verify_recovered_baseline, *, system_root, run=subprocess.run):
    """Bind a validated private packet and trusted Windows installation directory."""
    root = Path(system_root)
    if not root.is_absolute():
        raise ValueError("expected an absolute Windows system root")
    powershell = root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    bridge = SCRIPTS / "Invoke-WslMirroredRecoveryStep.ps1"
    body = json.dumps(binding, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    if len(body) > MAX_BINDING_BYTES:
        raise ValueError("private recovery binding is too large")

    def invoke(operation):
        try:
            result = run(
                [str(powershell), "-NoProfile", "-NonInteractive", "-File", str(bridge), "-Operation", operation],
                input=body,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        # Exact reply avoids trusting extra output or an ambiguous process result.
        return result.returncode == 0 and result.stdout.rstrip(b"\r\n") == VERIFIED

    return OPERATIONS(
        lambda: invoke("restore-config"),
        lambda: invoke("restore-firewall"),
        lambda: invoke("verify-settings"),
        lambda: invoke("shutdown-wsl"),
        verify_recovered_baseline,
    )
