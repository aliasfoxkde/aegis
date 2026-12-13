#!/usr/bin/env python3
"""Run explicitly scoped local verification without replacing CI."""

from __future__ import annotations

import argparse
import json
import math
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
LOG_LIMIT = 4_000
DEFAULT_TIMEOUT_SECONDS = 1_800


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(
        description=(
            "Run explicit local verification scopes. Package selection is manual; "
            "this command does not infer impact from changed paths."
        )
    )
    cli.add_argument("mode", choices=("hygiene", "package", "workspace"))
    cli.add_argument("--package", help="Cargo package to verify in package mode")
    cli.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"timeout per command (default: {DEFAULT_TIMEOUT_SECONDS:g})",
    )
    cli.add_argument(
        "--offline",
        action="store_true",
        help="ask Cargo to use only dependencies already present in its cache",
    )
    cli.add_argument(
        "--dry-run",
        action="store_true",
        help="print the selected commands without running them",
    )
    cli.add_argument(
        "--json",
        action="store_true",
        help="write a versioned JSON receipt to stdout",
    )
    return cli


def cargo_args(args: argparse.Namespace, *values: str) -> list[str]:
    command = ["cargo", *values]
    boundary = command.index("--") if "--" in command else len(command)
    command.insert(boundary, "--locked")
    if args.offline:
        command.insert(boundary, "--offline")
    return command


def command_plan(args: argparse.Namespace) -> list[tuple[str, list[str]]]:
    plan: list[tuple[str, list[str]]] = []
    if args.mode == "package":
        plan.append(
            (
                "workspace package inventory",
                [
                    "cargo",
                    "metadata",
                    "--offline",
                    "--no-deps",
                    "--format-version",
                    "1",
                    "--locked",
                ],
            )
        )
    plan.extend(
        [
        ("format", ["cargo", "fmt", "--all", "--", "--check"]),
        ("repository checks", ["scripts/check-fast.sh"]),
        ]
    )
    if args.mode == "package":
        plan.extend(
            [
                (
                    "package Clippy",
                    cargo_args(
                        args,
                        "clippy",
                        "--package",
                        args.package,
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
                (
                    "package tests",
                    cargo_args(args, "test", "--package", args.package),
                ),
            ]
        )
    elif args.mode == "workspace":
        plan.extend(
            [
                (
                    "workspace Clippy",
                    cargo_args(
                        args,
                        "clippy",
                        "--workspace",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ),
                ),
                (
                    "workspace tests",
                    cargo_args(args, "test", "--workspace"),
                ),
                (
                    "workspace Rustdoc",
                    cargo_args(args, "doc", "--workspace", "--no-deps"),
                ),
            ]
        )
    return plan


def terminate_process(process: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT)
            process.wait(timeout=3)
            return
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=3)
            return
        except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                process.kill()
    process.wait()


def run_one(
    label: str,
    command: list[str],
    timeout: float,
    capture: bool,
    output_limit: int = LOG_LIMIT,
) -> dict[str, Any]:
    started = time.monotonic()
    entry: dict[str, Any] = {
        "name": label,
        "command": command,
        "status": "error",
        "exit_code": None,
        "duration_seconds": 0.0,
    }
    if not capture:
        print(f"[RUN] {label}: {shlex.join(command)}", flush=True)
    try:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
            start_new_session=os.name != "nt",
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            ),
        )
        try:
            output, errors = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            terminate_process(process)
            remainder, error_remainder = process.communicate()
            output = (error.output or "") + (remainder or "")
            entry["status"] = "timed_out"
            entry["exit_code"] = process.returncode
            if capture and output:
                entry["output_tail"] = output[-output_limit:]
            errors = (error.stderr or "") + (error_remainder or "")
            if capture and errors:
                entry["error_tail"] = errors[-LOG_LIMIT:]
            entry["error"] = f"timed out after {timeout:g} seconds"
        else:
            entry["exit_code"] = process.returncode
            entry["status"] = "passed" if process.returncode == 0 else "failed"
            if capture and output:
                entry["output_tail"] = output[-output_limit:]
            if capture and errors:
                entry["error_tail"] = errors[-LOG_LIMIT:]
    except OSError as error:
        entry["error"] = str(error)
    entry["duration_seconds"] = round(time.monotonic() - started, 3)
    if not capture:
        status = entry["status"].upper()
        print(
            f"[{status}] {label} ({entry['duration_seconds']:.3f}s)"
            + (f": {entry['error']}" if entry.get("error") else ""),
            flush=True,
        )
    return entry


def package_exists(
    package: str, command: list[str], timeout: float, human: bool
) -> dict[str, Any]:
    if human:
        print(f"[RUN] workspace package inventory: {shlex.join(command)}", flush=True)
    result = run_one(
        "workspace package inventory", command, timeout, capture=True, output_limit=1_000_000
    )
    if result["status"] != "passed":
        if human:
            print(
                f"[{result['status'].upper()}] workspace package inventory "
                f"({result['duration_seconds']:.3f}s): {result.get('error', 'metadata failed')}"
            )
        return result
    try:
        output = result.pop("output_tail", "")
        result.pop("error_tail", None)
        metadata = json.loads(output)
        packages = {item["name"] for item in metadata.get("packages", [])}
        if package not in packages:
            result["status"] = "error"
            result["exit_code"] = 2
            result["error"] = f"unknown workspace package {package!r}"
        else:
            result["package"] = package
    except (json.JSONDecodeError, TypeError, KeyError) as error:
        result["status"] = "error"
        result["exit_code"] = 2
        result["error"] = f"could not read Cargo package inventory: {error}"
    if result["status"] != "passed" and result.get("output_tail"):
        result["error"] = result.get("error", result["output_tail"])
    if result["status"] != "passed" and result.get("error_tail"):
        result["error"] = result.get("error", result["error_tail"])
    if human:
        print(
            f"[{result['status'].upper()}] workspace package inventory "
            f"({result['duration_seconds']:.3f}s)"
            + (f": {result['error']}" if result.get("error") else ""),
            flush=True,
        )
    return result


def keep_receipt_logs_out_of_json(stage: dict[str, Any]) -> None:
    for key in ("output_tail", "error_tail"):
        value = stage.pop(key, None)
        if value:
            sys.stderr.write(value)
            if not value.endswith("\n"):
                sys.stderr.write("\n")


def main(argv: list[str] | None = None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    if not math.isfinite(args.timeout_seconds) or args.timeout_seconds <= 0:
        cli.error("--timeout-seconds must be a finite positive number")
    if args.mode == "package" and not args.package:
        cli.error("package mode requires --package")
    if args.mode != "package" and args.package:
        cli.error("--package is valid only with package mode")

    plan = command_plan(args)
    if args.dry_run:
        receipt = {
            "schema_version": 1,
            "mode": args.mode,
            "scope": args.package or "workspace",
            "root": str(ROOT),
            "status": "planned",
            "stages": [
                {"name": label, "command": command, "status": "not_run"}
                for label, command in plan
            ],
        }
        if args.json:
            print(json.dumps(receipt, indent=2))
        else:
            for stage in receipt["stages"]:
                print(f"{stage['name']}: {shlex.join(stage['command'])}")
            print("Plan only; no commands were run.")
        return 0

    if not args.json:
        print(f"Scope: {args.mode} ({args.package or 'workspace'})")
        print("This receipt covers only the listed commands; hosted CI remains authoritative.")

    stages: list[dict[str, Any]] = []
    for index, (label, command) in enumerate(plan):
        if label == "workspace package inventory":
            stage = package_exists(
                args.package, command, args.timeout_seconds, human=not args.json
            )
        else:
            stage = run_one(label, command, args.timeout_seconds, args.json)
        if args.json:
            keep_receipt_logs_out_of_json(stage)
        stages.append(stage)
        if stage["status"] != "passed":
            for skipped_label, skipped_command in plan[index + 1 :]:
                stages.append(
                    {
                        "name": skipped_label,
                        "command": skipped_command,
                        "status": "skipped",
                        "reason": f"stopped after {stage['status']} stage {label}",
                    }
                )
            return emit_result(args, stages, stage["status"])

    return emit_result(args, stages, "passed")


def emit_result(args: argparse.Namespace, stages: list[dict[str, Any]], status: str) -> int:
    receipt = {
        "schema_version": 1,
        "mode": args.mode,
        "scope": args.package or "workspace",
        "root": str(ROOT),
        "status": status,
        "stages": stages,
    }
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        durations = [stage.get("duration_seconds", 0.0) for stage in stages]
        print(
            f"Result: {status}; {sum(durations):.3f}s across {len(stages)} stages."
        )
    if status == "passed":
        return 0
    if status == "timed_out":
        return 124
    return 2 if status == "error" else 1


if __name__ == "__main__":
    raise SystemExit(main())
