"""Private commands for rendering and qualifying the dedicated Service release."""

import argparse
import os
import stat
import sys

from . import release_boundary
from .service_namespace import _held_path, check_separate_paths
from .service_policy import parse_private_json
from .service_release import (
    ReleaseAuthority,
    ServiceAcceptanceError,
    apply_next,
    finish_withdrawal,
    inspect_services,
    prepare_services,
    recover_receipts,
    rollback_next,
)
from .tailscale_policy import MAX_BODY, PolicyError, _directory, _json, _path, _private_write, _sha


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser("service-release", help="work with the separate two-Service release")
    actions = parser.add_subparsers(dest="service_action", required=True)
    for command in ("render", "plan"):
        action = actions.add_parser(command)
        action.add_argument("--bundle", required=True)
        action.add_argument("--baseline", required=True)
        action.add_argument("--output-dir", required=True)
        if command == "plan":
            action.add_argument("--approval", required=True)
            action.add_argument("--approval-sha256", required=True)
    for command in ("deploy", "rollback", "recover"):
        action = actions.add_parser(command)
        action.add_argument("--plan", required=True)
        action.add_argument("--approved-sha256", required=True)
        action.add_argument("--receipt", required=True)
        if command != "recover":
            action.add_argument("--progress")


def _read(value: str) -> bytes:
    path = _path(value)
    try:
        with _held_path(str(path.parent)) as (parent, _):
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise PolicyError("PRIVATE_FILE_UNSAFE")
                payload = stream.read(MAX_BODY + 1)
                if len(payload) > MAX_BODY:
                    raise PolicyError("PRIVATE_FILE_TOO_LARGE")
                return payload
    except OSError:
        raise PolicyError("PRIVATE_FILE_UNAVAILABLE") from None


def _prepare(args: argparse.Namespace, pair: release_boundary.BoundaryPair) -> None:
    bundle = parse_private_json(_read(args.bundle))
    baseline = parse_private_json(_read(args.baseline))
    _check_targets(baseline, pair)
    check_separate_paths(args.output_dir, baseline["incumbent"]["root"])
    check_separate_paths(args.output_dir, baseline["namespace"]["parent"])
    output = _directory(args.output_dir)
    if any(output.iterdir()):
        raise PolicyError("SERVICE_OUTPUT_NOT_EMPTY")
    if args.service_action == "render":
        evidence = inspect_services(bundle, baseline, output / "render")
        _private_write(output / "evidence.json", _json(evidence))
        return
    payload = _read(args.approval)
    if _sha(payload) != args.approval_sha256:
        raise PolicyError("SERVICE_APPROVAL_MISMATCH")
    plan = prepare_services(bundle, baseline, parse_private_json(payload),
                            rendered_dir=output / "render", state_dir=output)
    _private_write(output / "plan.json", _json(plan))


def _check_targets(baseline, pair):
    if (
        release_boundary._absolute(baseline["incumbent"]["root"]) != pair.ordinary.target
        or release_boundary._absolute(baseline["namespace"]["parent"]) != pair.service.target
    ):
        raise PolicyError("RELEASE_WRONG_DESTINATION")


def _admit_plan(args, plan, pair):
    pair.service.side_inputs(args)
    _check_targets(plan["baseline"], pair)
    pair.service.operand(plan["transaction_directory"]["path"])


def _execute(args: argparse.Namespace, authority: ReleaseAuthority, pair: release_boundary.BoundaryPair) -> None:
    payload = _read(args.plan)
    digest = args.approved_sha256
    if _sha(payload) != digest:
        raise PolicyError("SERVICE_PLAN_HASH_MISMATCH")
    plan = parse_private_json(payload)
    baseline = plan["baseline"]
    _admit_plan(args, plan, pair)
    check_separate_paths(args.receipt, baseline["incumbent"]["root"])
    check_separate_paths(args.receipt, baseline["namespace"]["parent"])
    receipt = _path(args.receipt)
    _directory(receipt.parent)
    if receipt.exists():
        raise PolicyError("PRIVATE_FILE_CREATE_REFUSED")
    if args.service_action == "recover":
        _admit_plan(args, plan, release_boundary.current("service"))
        applied, undone = recover_receipts(plan, authority, approved_sha256=digest)
        _private_write(receipt, _json({"applied": applied, "undone": undone}))
        return
    progress = (parse_private_json(_read(args.progress)) if args.progress
                else {"applied": [], "undone": []})
    if (set(progress) != {"applied", "undone"}
            or not all(isinstance(progress[key], list) and all(isinstance(row, dict) for row in progress[key])
                       for key in ("applied", "undone"))):
        raise PolicyError("SERVICE_PROGRESS_UNQUALIFIED")
    applied, undone = progress["applied"], progress["undone"]
    try:
        _admit_plan(args, plan, release_boundary.current("service"))
        if args.service_action == "deploy":
            if undone:
                raise PolicyError("SERVICE_ROLLBACK_STARTED")
            applied.append(apply_next(plan, authority, applied, approved_sha256=digest))
        elif applied and len(applied) == len(undone):
            progress["withdrawal"] = finish_withdrawal(plan, authority, applied, undone, approved_sha256=digest)
        else:
            undone.append(rollback_next(plan, authority, applied, undone, approved_sha256=digest))
    except ServiceAcceptanceError as exc:
        (applied if args.service_action == "deploy" else undone).append(exc.receipt)
        _private_write(receipt, _json(progress))
        raise
    _private_write(receipt, _json(progress))


def run(args: argparse.Namespace, *, authority: ReleaseAuthority | None = None) -> int:
    try:
        pair = release_boundary.current("service")
        pair.service.side_inputs(args)
        if args.service_action in ("render", "plan"):
            _prepare(args, pair)
        elif authority is None:
            raise PolicyError("SERVICE_EXCLUSIVE_AUTHORITY_REQUIRED")
        else:
            _execute(args, authority, pair)
    except PolicyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        print("SERVICE_INPUT_UNQUALIFIED", file=sys.stderr)
        return 2
    return 0
