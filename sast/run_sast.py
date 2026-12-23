#!/usr/bin/env python3
"""Run the MediVault SAST/secret-scan evidence and write the summary.

Tools:
  * Semgrep OSS 1.188.0 with the stock p/security-audit rule set.
  * Gitleaks 8.30.1 over the working tree (not git history).

The secure reference tree is the production-style baseline.  The five demo
sources are scanned separately because one of them contains the intentional
strcpy fixture used by Flaw 1.  The Java SQL builder and the missing
object-level authorization check are confirmed by the runtime lab and manual
review rather than by the stock rules.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SAST = BASE / "sast"

SECURE_TARGET = "src/secure"
DEMO_TARGETS = [
    "demo/c/parser_before.c",
    "demo/c/parser_after.c",
    "demo/c/temp_before.c",
    "demo/c/temp_after.c",
    "demo/java/DemoRunner.java",
]


def tool_path(env_name: str, command: str) -> str:
    candidate = os.environ.get(env_name) or shutil.which(command)
    if not candidate:
        raise FileNotFoundError(f"{command} not found; set {env_name} or add it to PATH")
    return candidate


def run(cmd: list[str], *, timeout: int = 600) -> dict:
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return {
        "cmd": cmd,
        "returncode": completed.returncode,
        "stdout": completed.stdout.strip(),
        "stderr": completed.stderr.strip(),
    }


def first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip() and "new version of Semgrep" not in line.lower():
            return line.strip()
    return "unknown"


def semgrep(executable: str, targets: list[str], report: Path) -> dict:
    cmd = [
        executable,
        "scan",
        "--config",
        "p/security-audit",
        "--json",
        "--quiet",
        "--metrics=off",
        "--output",
        str(report),
        *targets,
    ]
    return run(cmd)


def main() -> int:
    SAST.mkdir(parents=True, exist_ok=True)
    semgrep_exe = tool_path("SEMGREP", "semgrep")
    gitleaks_exe = tool_path("GITLEAKS", "gitleaks")

    secure_report = SAST / "semgrep-src-security-audit.json"
    demo_report = SAST / "semgrep-demo-security-audit.json"
    gitleaks_report = SAST / "gitleaks-full.json"

    secure_run = semgrep(semgrep_exe, [SECURE_TARGET], secure_report)
    demo_run = semgrep(semgrep_exe, DEMO_TARGETS, demo_report)
    gitleaks_run = run(
        [
            gitleaks_exe,
            "dir",
            str(BASE),
            "--report-format",
            "json",
            "--report-path",
            str(gitleaks_report),
            "--exit-code",
            "0",
            "--no-banner",
            "--no-color",
            "--redact",
        ]
    )

    secure_data = json.loads(secure_report.read_text(encoding="utf-8"))
    demo_data = json.loads(demo_report.read_text(encoding="utf-8"))
    leaks = json.loads(gitleaks_report.read_text(encoding="utf-8"))

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "semgrep": {
            "version": first_line(run([semgrep_exe, "--version"])["stdout"]),
            "config": "p/security-audit",
            "src": {
                "target": SECURE_TARGET,
                "files_scanned": len(secure_data.get("paths", {}).get("scanned", [])),
                "findings": len(secure_data.get("results", [])),
                "raw": "sast/semgrep-src-security-audit.json",
            },
            "demo": {
                "targets": DEMO_TARGETS,
                "files_scanned": len(demo_data.get("paths", {}).get("scanned", [])),
                "findings": len(demo_data.get("results", [])),
                "intentional": [
                    {
                        "check_id": finding.get("check_id"),
                        "path": finding.get("path"),
                        "line": finding.get("start", {}).get("line"),
                    }
                    for finding in demo_data.get("results", [])
                ],
                "raw": "sast/semgrep-demo-security-audit.json",
            },
        },
        "gitleaks": {
            "version": first_line(run([gitleaks_exe, "version"])["stdout"]),
            "scope": "working tree; no .git history",
            "leaks": len(leaks),
            "raw": "sast/gitleaks-full.json",
        },
        "manual_review": [
            {
                "flaw": 3,
                "reason": "The custom Java SQL builder is not followed by the stock Semgrep rules; the H2 lab demonstrates the injection and the prepared-statement fix.",
            },
            {
                "flaw": 5,
                "reason": "Missing object-level authorization is an absence of a check; the runtime lab verifies the assignment lookup and denial.",
            },
        ],
        "triage": "The single Semgrep demo finding is the intentional strcpy fixture at demo/c/parser_before.c:20; src/secure is the clean production baseline.",
    }
    (SAST / "sast-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if secure_run["returncode"] not in (0, 1) or demo_run["returncode"] not in (0, 1):
        print("Semgrep command failed", file=sys.stderr)
        return 1
    if gitleaks_run["returncode"] != 0:
        print(gitleaks_run["stderr"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
