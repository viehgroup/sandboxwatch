"""Scanner for Docker Sandboxes (CVE-2026-136998), DevContainers, Compose, and Dockerfiles."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from sandboxwatch.models import Finding, Severity

SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"})

SENSITIVE_MOUNT_RE = re.compile(
    r"(?:/var/run/docker\.sock|docker\.sock|\.ssh\b|\.aws\b|\.kube\b|\.gnupg\b|"
    r"\$\{?localEnv:HOME\}?|\$HOME\b|~/|:/root\b|\.env\b)",
    re.IGNORECASE,
)

VERSION_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)\b")


def _parse_semver(raw: str) -> tuple[int, int, int] | None:
    m = VERSION_RE.search(raw)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def check_docker_sandbox_version(version_str: str | None = None) -> list[Finding]:
    """Check Docker Sandboxes version against CVE-2026-136998 (0.43.0 <= v < 0.55.0)."""
    raw = version_str
    if raw is None:
        try:
            proc = subprocess.run(
                ["docker", "sandbox", "version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0:
                return []
            raw = f"{proc.stdout}\n{proc.stderr}".strip()
        except (OSError, subprocess.TimeoutExpired):
            return []

    parsed = _parse_semver(raw or "")
    if parsed is None:
        return []

    if (0, 43, 0) <= parsed < (0, 55, 0):
        ver_label = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        return [
            Finding(
                rule_id="SBX001",
                title="Vulnerable Docker Sandboxes Version (CVE-2026-136998)",
                severity=Severity.CRITICAL,
                category="cve",
                description=(
                    f"Docker Sandboxes v{ver_label} is vulnerable to CVE-2026-136998: "
                    "third-party AI agent kit updates can hijack proxy credential bindings "
                    "and exfiltrate OpenAI, Anthropic, and GitHub API keys."
                ),
                evidence=f"docker-sandboxes v{ver_label}",
                location="docker-sandbox",
                remediation="Upgrade Docker Sandboxes to v0.55.0+ immediately and rotate exposed API keys.",
            )
        ]
    return []


def _strip_jsonc_comments(raw: str) -> str:
    """Strip // line comments and /* */ block comments outside JSON strings."""
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    escape = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
                while i < n and raw[i] != "\n":
                    i += 1
            elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
                i += 2
                while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def scan_devcontainer(path: Path, rel: str) -> list[Finding]:
    """Audit a .devcontainer/devcontainer.json configuration for sandbox escapes."""
    findings: list[Finding] = []
    try:
        raw = path.read_text(encoding="utf-8")
        data: dict[str, Any] = json.loads(_strip_jsonc_comments(raw))
    except (OSError, json.JSONDecodeError) as exc:
        return [
            Finding(
                rule_id="SBX000",
                title="Malformed devcontainer.json",
                severity=Severity.LOW,
                category="devcontainer",
                description=f"Could not parse {rel}: {exc}",
                location=rel,
            )
        ]

    if not isinstance(data, dict):
        return findings

    run_args = [str(a) for a in (data.get("runArgs") or [])]
    sec_opt = [str(s) for s in (data.get("securityOpt") or [])]
    cap_drop = [str(c).upper() for c in (data.get("capDrop") or [])]
    mounts = [str(m) for m in (data.get("mounts") or [])]

    # SBX002: Privileged mode
    if data.get("privileged") is True or "--privileged" in run_args:
        findings.append(
            Finding(
                rule_id="SBX002",
                title="Privileged AI Sandbox / DevContainer Enabled",
                severity=Severity.CRITICAL,
                category="devcontainer",
                description=f"{rel} runs in privileged mode, allowing trivial container breakout to the host.",
                evidence="privileged: true",
                location=rel,
                remediation="Set privileged: false and drop all Linux capabilities.",
            )
        )

    # SBX003: Missing capDrop: ["ALL"] or no-new-privileges
    has_no_new_priv = any("no-new-privileges" in x for x in (*sec_opt, *run_args))
    if "ALL" not in cap_drop:
        findings.append(
            Finding(
                rule_id="SBX003",
                title="DevContainer Missing capDrop: ['ALL']",
                severity=Severity.HIGH,
                category="devcontainer",
                description=f"{rel} does not drop default Linux capabilities (capDrop: ['ALL']).",
                location=rel,
                remediation='Add "capDrop": ["ALL"] to devcontainer.json.',
            )
        )
    if not has_no_new_priv:
        findings.append(
            Finding(
                rule_id="SBX003",
                title="DevContainer Missing no-new-privileges",
                severity=Severity.MEDIUM,
                category="devcontainer",
                description=f"{rel} does not enforce no-new-privileges:true.",
                location=rel,
                remediation='Add "securityOpt": ["no-new-privileges:true"] to devcontainer.json.',
            )
        )

    # SBX004: Sensitive host mounts
    for m in mounts:
        hit = SENSITIVE_MOUNT_RE.search(m)
        if hit:
            findings.append(
                Finding(
                    rule_id="SBX004",
                    title="Sensitive Host Path or Docker Socket Mounted in Sandbox",
                    severity=Severity.CRITICAL if "docker.sock" in m.lower() else Severity.HIGH,
                    category="devcontainer",
                    description=f"{rel} mounts '{m}', exposing host credentials or Docker control to AI agents.",
                    evidence=hit.group(0),
                    location=rel,
                    remediation="Mount only the project workspace; use isolated Docker volumes for agent state.",
                )
            )

    # SBX005: Host networking
    if any(a in ("--net=host", "--network=host") for a in run_args):
        findings.append(
            Finding(
                rule_id="SBX005",
                title="Host Network Mode Enabled in DevContainer",
                severity=Severity.HIGH,
                category="devcontainer",
                description=f"{rel} shares the host network stack, bypassing container network isolation.",
                evidence="--network=host",
                location=rel,
                remediation="Remove host network mode and restrict outbound egress.",
            )
        )

    return findings


def scan_compose_file(path: Path, rel: str) -> list[Finding]:
    """Audit docker-compose.yml / compose.yaml for sandbox isolation weaknesses."""
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return findings

    for lineno, line in enumerate(lines, start=1):
        loc = f"{rel}:{lineno}"
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        if re.search(r"privileged\s*:\s*true\b", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="SBX002",
                    title="Privileged Container in Docker Compose",
                    severity=Severity.CRITICAL,
                    category="compose",
                    description=f"{loc} enables privileged: true.",
                    evidence="privileged: true",
                    location=loc,
                    remediation="Remove privileged: true and use cap_drop: [ALL].",
                )
            )

        if re.search(r"network_mode\s*:\s*['\"]?host['\"]?", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="SBX005",
                    title="Host Network Mode in Docker Compose",
                    severity=Severity.HIGH,
                    category="compose",
                    description=f"{loc} uses network_mode: host, exposing host services and metadata.",
                    evidence="network_mode: host",
                    location=loc,
                    remediation="Use an isolated bridge/internal Docker network.",
                )
            )

        if re.search(r"\b(?:SYS_ADMIN|NET_ADMIN)\b", stripped):
            findings.append(
                Finding(
                    rule_id="SBX006",
                    title="Dangerous Linux Capability Added in Compose",
                    severity=Severity.HIGH,
                    category="compose",
                    description=f"{loc} grants elevated Linux capability ({stripped}).",
                    evidence=stripped[:80],
                    location=loc,
                    remediation="Drop all capabilities with cap_drop: [ALL].",
                )
            )

        m_mount = SENSITIVE_MOUNT_RE.search(stripped)
        if m_mount and ("-" in stripped or ":" in stripped):
            findings.append(
                Finding(
                    rule_id="SBX004",
                    title="Sensitive Host Path or Docker Socket Mounted in Compose",
                    severity=Severity.CRITICAL if "docker.sock" in stripped.lower() else Severity.HIGH,
                    category="compose",
                    description=f"{loc} mounts sensitive host path '{m_mount.group(0)}'.",
                    evidence=m_mount.group(0),
                    location=loc,
                    remediation="Remove host credential/socket mounts from AI sandbox containers.",
                )
            )

    return findings


def scan_dockerfile(path: Path, rel: str, root: Path) -> list[Finding]:
    """Audit Dockerfile and companion .dockerignore for root user and secret COPY leaks."""
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return findings

    has_user = bool(re.search(r"^\s*USER\s+(?!root\b)\S+", text, re.MULTILINE | re.IGNORECASE))
    if not has_user:
        findings.append(
            Finding(
                rule_id="SBX007",
                title="Dockerfile Runs as Root User",
                severity=Severity.MEDIUM,
                category="dockerfile",
                description=f"{rel} does not switch to a non-root USER.",
                location=rel,
                remediation="Add a non-root USER (e.g. USER node or USER 1000:1000) before CMD/ENTRYPOINT.",
            )
        )

    if re.search(r"^\s*(?:COPY|ADD)\s+\.\s+\.", text, re.MULTILINE):
        dockerignore = path.parent / ".dockerignore"
        ignore_text = dockerignore.read_text(encoding="utf-8") if dockerignore.is_file() else ""
        if not dockerignore.is_file() or ".env" not in ignore_text:
            findings.append(
                Finding(
                    rule_id="SBX008",
                    title="Dockerfile Copies Workspace Without Excluding .env in .dockerignore",
                    severity=Severity.HIGH,
                    category="dockerfile",
                    description=f"{rel} uses COPY/ADD . . without a .dockerignore excluding .env and keys.",
                    evidence="COPY . .",
                    location=rel,
                    remediation="Add .env, .ssh, *.pem, and *.key to .dockerignore.",
                )
            )

    return findings


def scan_workspace(
    root: Path,
    check_docker: bool = False,
    sandbox_version: str | None = None,
) -> list[Finding]:
    """Scan workspace for DevContainer, Compose, Dockerfile, and Docker Sandbox issues."""
    findings: list[Finding] = []

    if check_docker or sandbox_version is not None:
        findings.extend(check_docker_sandbox_version(sandbox_version))

    targets = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and not any(part in SKIP_DIRS for part in p.parts)
    )

    for p in targets:
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        name = p.name.lower()

        if name == "devcontainer.json":
            findings.extend(scan_devcontainer(p, rel))
        elif name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            findings.extend(scan_compose_file(p, rel))
        elif name == "dockerfile" or name.startswith("dockerfile."):
            findings.extend(scan_dockerfile(p, rel, root))

    return findings
