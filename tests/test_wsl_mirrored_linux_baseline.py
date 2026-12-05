"""Passive WSL inventory fixtures. No operating-system commands are executed."""

import runpy
import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/wsl-mirrored-linux-baseline.py"
CAPTURE = runpy.run_path(str(SCRIPT))["capture"]


class LinuxBaselineTests(unittest.TestCase):
    def test_capture_preserves_scoped_metadata_and_empty_success(self):
        fixtures = {
            "wslinfo": "nat\n",
            "ss": (
                'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("fixture",pid=12,fd=4))\n'
                "udp UNCONN 0 0 [::]:53 [::]:*\n"
            ),
            "ip": (
                '[{"ifname":"fixture0","address":"00:00:5e:00:53:01","addr_info":'
                '[{"family":"inet","local":"192.0.2.2","prefixlen":24,"scope":"global"}]}]'
            ),
            "docker": "",
            "systemctl": "fixture.service loaded failed failed Consumed only as metadata\n",
        }
        result = CAPTURE(lambda argv: fixtures[argv[0]])
        rows = result["sections"]
        self.assertEqual(rows["networking_mode"], {"status": "observed", "items": ["nat"]})
        self.assertEqual(rows["docker"], {"status": "observed", "items": []})
        self.assertEqual(rows["listeners"]["items"], [
            {"protocol": "tcp", "address": "127.0.0.1", "port": 8080,
             "processes": [{"name": "fixture", "pid": 12}]},
            {"protocol": "udp", "address": "[::]", "port": 53, "processes": []},
        ])
        self.assertEqual(rows["interfaces"]["items"][0]["address"], "192.0.2.2")
        self.assertNotIn("00:00:5e:00:53:01", str(result))
        self.assertNotIn("Consumed only", str(result))
        self.assertEqual(rows["user_services"]["items"][0]["active"], "failed")

    def test_failure_is_not_reported_as_empty_success(self):
        def run(argv):
            if argv[0] == "docker":
                raise subprocess.TimeoutExpired(argv, 1)
            if argv[0] == "ss":
                return "unparseable"
            if argv[0] == "wslinfo":
                return "virtuoso"
            return "[]" if argv[0] == "ip" else ""

        rows = CAPTURE(run)["sections"]
        for key in ("docker", "listeners", "networking_mode"):
            self.assertEqual(rows[key], {"status": "unknown", "items": []})
        self.assertEqual(rows["interfaces"], {"status": "observed", "items": []})
