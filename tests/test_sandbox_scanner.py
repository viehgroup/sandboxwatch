"""Unit tests for sandboxwatch CVE-2026-136998, DevContainer, Compose, and Dockerfile."""

import json
from pathlib import Path

from sandboxwatch.cli import HARDENED_DEVCONTAINER
from sandboxwatch.reporting import format_html, format_json, format_sarif
from sandboxwatch.scanner import check_docker_sandbox_version, scan_workspace


def test_cve_2026_136998_version_check() -> None:
    vuln = check_docker_sandbox_version("Docker Sandboxes version v0.50.0")
    assert len(vuln) == 1
    assert vuln[0].rule_id == "SBX001"

    patched = check_docker_sandbox_version("Docker Sandboxes version v0.55.0")
    assert patched == []


def test_devcontainer_compose_and_dockerfile_findings(tmp_path: Path) -> None:
    dc_dir = tmp_path / ".devcontainer"
    dc_dir.mkdir()
    (dc_dir / "devcontainer.json").write_text(
        '// JSONC comment\n'
        '{\n'
        '  "privileged": true,\n'
        '  "mounts": ["source=${localEnv:HOME}/.ssh,target=/root/.ssh,type=bind"],\n'
        '  "runArgs": ["--network=host"]\n'
        '}\n',
        encoding="utf-8",
    )

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  agent:\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    cap_add: [SYS_ADMIN]\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )

    (tmp_path / "Dockerfile").write_text("FROM python:3.12\nCOPY . .\n", encoding="utf-8")

    findings = scan_workspace(tmp_path, sandbox_version="0.49.1")
    rule_ids = {f.rule_id for f in findings}
    for expected in ("SBX001", "SBX002", "SBX003", "SBX004", "SBX005", "SBX006", "SBX007", "SBX008"):
        assert expected in rule_ids

    sarif = json.loads(format_sarif(findings))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)

    js = json.loads(format_json(findings))
    assert js["vendor"] == "VIEH Security"

    html_out = format_html(findings)
    assert "sandboxwatch Security Report" in html_out
    assert "SBX001" in html_out


def test_hardened_devcontainer_passes_clean(tmp_path: Path) -> None:
    dc_dir = tmp_path / ".devcontainer"
    dc_dir.mkdir()
    (dc_dir / "devcontainer.json").write_text(json.dumps(HARDENED_DEVCONTAINER), encoding="utf-8")
    assert scan_workspace(tmp_path) == []
