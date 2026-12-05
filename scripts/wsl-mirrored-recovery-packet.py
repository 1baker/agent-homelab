#!/usr/bin/env python3
"""Validate a reviewed, private WSL rollback packet without running operations."""

import argparse
import configparser
import hashlib
import json
import re
import stat
from pathlib import Path
from uuid import UUID

MAX_BYTES = 128 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
ATTEMPT = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
FILENAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}\Z")
ARTIFACTS = {
    "config_backup", "config_candidate", "firewall_baseline",
    "firewall_candidate", "exposure_matrix",
}


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON property")
        result[key] = value
    return result


def _reviewed_bytes(path, expected):
    if not isinstance(expected, str) or not DIGEST.fullmatch(expected):
        raise ValueError("invalid pinned digest")
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or (
        getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("expected private regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("file differs from the reviewed bytes")
    return data


def _object(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return value


def _mode(data):
    reader = configparser.ConfigParser(interpolation=None)
    reader.read_string(data.decode("utf-8-sig"))
    return reader.get("wsl2", "networkingMode").strip().lower()


def validate_packet(path, expected_digest, *, attempt, baseline_boot, post_switch_boot, scope_sha256):
    if not ATTEMPT.fullmatch(attempt) or not DIGEST.fullmatch(scope_sha256):
        raise ValueError("invalid supervisor attempt or scope")
    if str(UUID(baseline_boot)) != baseline_boot or str(UUID(post_switch_boot)) != post_switch_boot:
        raise ValueError("expected canonical boot IDs")
    if baseline_boot == post_switch_boot:
        raise ValueError("post-switch boot must differ from baseline")

    path = Path(path)
    packet = _object(_reviewed_bytes(path, expected_digest))
    expected = {
        "schema": 1, "attempt": attempt, "baseline_boot": baseline_boot,
        "scope_sha256": scope_sha256,
    }
    if set(packet) != {*expected, "artifacts"}:
        raise ValueError("unexpected packet fields")
    if type(packet["schema"]) is not int or any(packet[key] != value for key, value in expected.items()):
        raise ValueError("packet binding mismatch")

    refs = packet["artifacts"]
    if not isinstance(refs, dict) or set(refs) != ARTIFACTS:
        raise ValueError("packet artifact coverage mismatch")
    loaded = {}
    seen = {path.name.casefold()}
    for key, ref in refs.items():
        if not isinstance(ref, dict) or set(ref) != {"file", "sha256"}:
            raise ValueError("invalid artifact reference")
        name = ref["file"]
        if not isinstance(name, str) or not FILENAME.fullmatch(name) or ".." in name or name.casefold() in seen:
            raise ValueError("unexpected artifact name")
        if key == "exposure_matrix" and ref["sha256"] != scope_sha256:
            raise ValueError("exposure matrix differs from approved scope")
        seen.add(name.casefold())
        loaded[key] = _reviewed_bytes(path.parent / name, ref["sha256"])

    if _mode(loaded["config_backup"]) != "nat" or _mode(loaded["config_candidate"]) != "mirrored":
        raise ValueError("unexpected backup or candidate networking mode")
    for key in ("firewall_baseline", "firewall_candidate", "exposure_matrix"):
        _object(loaded[key])
    return loaded


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packet", type=Path)
    parser.add_argument("--packet-sha256", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--baseline-boot", required=True)
    parser.add_argument("--post-switch-boot", required=True)
    parser.add_argument("--scope-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        validate_packet(
            args.packet, args.packet_sha256, attempt=args.attempt, baseline_boot=args.baseline_boot,
            post_switch_boot=args.post_switch_boot, scope_sha256=args.scope_sha256,
        )
    except (ValueError, OSError, RecursionError, configparser.Error):
        print('{"status":"packet_refused"}')
        return 1
    print('{"status":"packet_verified"}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
