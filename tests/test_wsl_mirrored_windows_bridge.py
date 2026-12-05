"""Fixture-only supervisor bridge tests with no host subprocesses."""

import json
import os
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-windows-bridge.py"
BRIDGE = runpy.run_path(str(SCRIPT))["make_windows_operations"]
SYSTEM_DIRECTORY = Path(__file__).resolve().parent / "fixture-system"


class WindowsBridgeTests(unittest.TestCase):
    def test_fixed_script_owner_payload_and_distinct_readback(self):
        calls = []
        binding = {"fixture": "value"}
        def run(argv, **options):
            calls.append((argv, options))
            return subprocess.CompletedProcess(argv, 0, b'{"status":"verified"}\r\n')

        with patch.dict(os.environ, {"SystemRoot": "untrusted", "PSModulePath": "untrusted", "PATH": "untrusted"}):
            operations = BRIDGE(binding, system_directory=SYSTEM_DIRECTORY, run=run)
        self.assertTrue(operations.preflight())
        self.assertTrue(operations.restore_wsl_config())
        self.assertTrue(operations.restore_firewall())
        self.assertTrue(operations.verify_restored_settings())
        self.assertTrue(operations.shutdown_wsl())
        self.assertEqual(operations.restart_wsl(2.5), b'{"status":"verified"}')
        self.assertEqual(operations.restart_wsl(0), b"")
        self.assertEqual(
            [argv[-1] for argv, _ in calls],
            ["preflight", "restore-config", "restore-firewall", "verify-settings", "shutdown-wsl", "restart-wsl"],
        )
        for argv, options in calls:
            self.assertEqual(Path(argv[0]), SYSTEM_DIRECTORY / "WindowsPowerShell/v1.0/powershell.exe")
            self.assertTrue(argv[-3].endswith("Invoke-WslMirroredRecoveryStep.ps1"))
            self.assertEqual(json.loads(options["input"]), binding)
            self.assertEqual(options["timeout"], 2.5 if argv[-1] == "restart-wsl" else 30)
            self.assertEqual(options["cwd"], SYSTEM_DIRECTORY)
            self.assertEqual(options["env"], {
                "SystemRoot": str(SYSTEM_DIRECTORY.parent), "windir": str(SYSTEM_DIRECTORY.parent),
                "PATH": str(SYSTEM_DIRECTORY),
                "PSModulePath": str(SYSTEM_DIRECTORY / "WindowsPowerShell/v1.0/Modules"),
            })
            self.assertNotIn("value", argv)

    def test_uncertain_result_does_not_dispatch_again(self):
        for returncode, stdout in (
            (1, b'{"status":"verified"}'), (0, b'warning\n{"status":"verified"}'),
        ):
            with self.subTest(returncode=returncode, stdout=stdout):
                calls = []
                def run(argv, **options):
                    calls.append(argv)
                    return subprocess.CompletedProcess(argv, returncode, stdout)

                operations = BRIDGE({}, system_directory=SYSTEM_DIRECTORY, run=run)
                self.assertFalse(operations.shutdown_wsl())
                self.assertEqual(len(calls), 1)

    def test_timeout_reports_uncertainty(self):
        def timeout(argv, **options):
            raise subprocess.TimeoutExpired(argv, options["timeout"])

        operations = BRIDGE({}, system_directory=SYSTEM_DIRECTORY, run=timeout)
        self.assertFalse(operations.shutdown_wsl())
