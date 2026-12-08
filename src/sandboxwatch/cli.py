"""Command-line interface for sandboxwatch."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sandboxwatch import __version__
from sandboxwatch.models import Severity
from sandboxwatch.reporting import format_html, format_json, format_sarif, format_text
from sandboxwatch.scanner import scan_workspace

SEVERITY_ORDER: dict[str, int] = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}

HARDENED_DEVCONTAINER = {
    "name": "Hardened AI Agent Sandbox (VIEH Security)",
    "image": "mcr.microsoft.com/devcontainers/base:ubuntu",
    "privileged": False,
    "capDrop": ["ALL"],
    "securityOpt": ["no-new-privileges:true"],
    "runArgs": ["--security-opt=no-new-privileges:true"],
    "remoteUser": "vscode",
}


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Path not found: {root}", file=sys.stderr)
        return 2

    findings = scan_workspace(
        root,
        check_docker=args.check_docker,
        sandbox_version=args.sandbox_version,
    )

    if args.format == "json":
        rendered = format_json(findings)
    elif args.format == "sarif":
        rendered = format_sarif(findings)
    elif args.format == "html":
        rendered = format_html(findings)
    else:
        rendered = format_text(findings)

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.format.upper()} report to {args.out}")
    else:
        print(rendered)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity.value] >= threshold for f in findings):
            return 1
    return 0


def _cmd_harden(args: argparse.Namespace) -> int:
    rendered = json.dumps(HARDENED_DEVCONTAINER, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote hardened devcontainer.json to {out_path}")
    else:
        print(rendered, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="sandboxwatch",
        description="AI Agent Sandbox, DevContainer & Docker Security Auditor by VIEH Security.",
    )
    parser.add_argument("--version", action="version", version=f"sandboxwatch {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_scan = sub.add_parser("scan", help="Audit DevContainers, Docker Compose, Dockerfiles, and Docker Sandboxes.")
    p_scan.add_argument("path", nargs="?", default=".", help="Workspace directory or config file.")
    p_scan.add_argument("--check-docker", action="store_true", help="Probe local 'docker sandbox version' for CVE-2026-136998.")
    p_scan.add_argument("--sandbox-version", default=None, help="Explicit Docker Sandboxes version string to check.")
    p_scan.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    p_scan.add_argument("--out", default=None, help="Write report to file instead of stdout.")
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Exit non-zero if findings meet or exceed this severity.",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_harden = sub.add_parser("harden", help="Generate a hardened .devcontainer/devcontainer.json template.")
    p_harden.add_argument("--out", default=None, help="Write hardened JSON to file instead of stdout.")
    p_harden.set_defaults(func=_cmd_harden)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
