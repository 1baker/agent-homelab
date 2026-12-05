#!/usr/bin/env python3
"""Collect passive WSL inventory. Keep the actual output in private custody."""

import json
import os
import re
import subprocess
from datetime import UTC, datetime

READ_TIMEOUT_SECONDS = 8
MAX_CAPTURE_BYTES = 2 * 1024 * 1024
NETWORK_MODES = {"nat", "mirrored", "none", "virtioproxy", "bridged"}
PROCESS = re.compile(r'"([^"]+)",pid=([0-9]+)')
DOCKER_FORMAT = '{"name":{{json .Names}},"ports":{{json .Ports}}}'


def read_command(argv):
    result = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "LC_ALL": "C"},
        check=True,
        timeout=READ_TIMEOUT_SECONDS,
    )
    if len(result.stdout) > MAX_CAPTURE_BYTES:
        raise ValueError("capture exceeds limit")
    return result.stdout.decode("utf-8")


def mode_rows(text):
    mode = text.strip().lower()
    if mode not in NETWORK_MODES:
        raise ValueError("unknown networking mode")
    return [mode]


def listener_rows(text):
    rows = []
    for line in text.splitlines():
        columns = line.split(maxsplit=6)
        protocol, endpoint = columns[0], columns[4]
        address, port = endpoint.rsplit(":", 1)
        port = int(port)
        if protocol not in {"tcp", "udp"} or not 0 <= port <= 65535:
            raise ValueError("invalid listener")
        processes = [
            {"name": name, "pid": int(pid)} for name, pid in PROCESS.findall(line)
        ]
        rows.append({"protocol": protocol, "address": address, "port": port, "processes": processes})
    return rows


def interface_rows(text):
    return [
        {
            "interface": interface["ifname"],
            "family": address["family"],
            "address": address["local"],
            "prefix_length": address["prefixlen"],
            "scope": address["scope"],
        }
        for interface in json.loads(text)
        for address in interface["addr_info"]
    ]


def docker_rows(text):
    rows = []
    for line in text.splitlines():
        item = json.loads(line)
        if item.keys() != {"name", "ports"} or not all(isinstance(value, str) for value in item.values()):
            raise ValueError("invalid Docker metadata")
        rows.append(item)
    return rows


def unit_rows(text):
    rows = []
    for line in text.splitlines():
        name, load, active, state, *_ = line.split()
        if not name.endswith(".service"):
            raise ValueError("invalid unit row")
        rows.append({"unit": name, "load": load, "active": active, "state": state})
    return rows


def capture(run=read_command):
    captured_at = datetime.now(UTC).isoformat()
    queries = {
        "networking_mode": (["wslinfo", "--networking-mode"], mode_rows),
        "listeners": (["ss", "-H", "-lntup"], listener_rows),
        "interfaces": (["ip", "-j", "address", "show"], interface_rows),
        "docker": (["docker", "ps", "--format", DOCKER_FORMAT], docker_rows),
        "user_services": (
            ["systemctl", "--user", "list-units", "--type=service", "--all", "--no-legend", "--plain"],
            unit_rows,
        ),
    }
    sections = {}
    for key, (argv, parse) in queries.items():
        try:
            sections[key] = {"status": "observed", "items": parse(run(argv))}
        except (OSError, subprocess.SubprocessError, ValueError, IndexError, KeyError, TypeError):
            sections[key] = {"status": "unknown", "items": []}
    return {"schema": 1, "captured_at_utc": captured_at, "sections": sections}


if __name__ == "__main__":
    print(json.dumps(capture(), separators=(",", ":")))
