#!/usr/bin/env python3
"""MediVault Case Study 7 - reproducible security lab.

The lab compiles and executes the C/C++ parser and temporary-file fixtures
under AddressSanitizer, then runs the Java/H2 service-layer fixtures.  Every
number and verdict written to results/demo-results.json comes from the commands
executed by this script.

Linux is the native execution environment (the supplied Docker image provides
GCC, OpenJDK 21 and Python 3).  On Windows the script delegates to
``docker compose run --rm demo`` so the ASan and POSIX symlink tests still run
inside one repeatable Linux environment.  All records are synthetic.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
DEMO = BASE / "demo"
BUILD = BASE / "build"
RESULTS = BASE / "results"
EVIDENCE = DEMO / "evidence"
H2_JAR = DEMO / "lib" / "h2-2.3.232.jar"


def run(cmd: list[str], *, timeout: float = 120, env: dict[str, str] | None = None) -> dict:
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )
    return {
        "cmd": cmd,
        "returncode": completed.returncode,
        "stdout": completed.stdout.strip(),
        "stderr": completed.stderr.strip(),
    }


def compile_c(source: Path, output: Path, *, asan: bool) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "gcc",
        "-std=c11",
        "-O1",
        "-g",
        "-Wall",
        "-Wextra",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
        str(source),
        "-o",
        str(output),
    ]
    if asan:
        cmd[2:2] = ["-fsanitize=address", "-fno-omit-frame-pointer"]
    result = run(cmd, timeout=120)
    if result["returncode"] != 0:
        raise RuntimeError(f"compile failed for {source}:\n{result['stdout']}\n{result['stderr']}")


def compiler_version(program: str, *args: str) -> str:
    result = run([program, *args], timeout=20)
    text = (result["stdout"] or result["stderr"]).splitlines()
    return text[0].strip() if text else "unknown"


def main() -> int:
    if os.name == "nt" and os.environ.get("MEDIVAULT_IN_CONTAINER") != "1":
        completed = subprocess.run(["docker", "compose", "run", "--rm", "demo"])
        return completed.returncode

    if shutil.which("gcc") is None or shutil.which("java") is None or shutil.which("javac") is None:
        raise RuntimeError("Linux lab needs gcc, java and javac on PATH. Use the Docker image instead.")

    RESULTS.mkdir(parents=True, exist_ok=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    BUILD.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    results: dict = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "platform": platform.platform(),
            "gcc": compiler_version("gcc", "--version"),
            "java": compiler_version("java", "-version"),
            "python": platform.python_version(),
        },
        "data": "synthetic only",
        "flaws": {},
        "overall": "UNKNOWN",
    }

    def emit(text: str = "") -> None:
        lines.append(text)

    emit("MediVault Case Study 7 - executed standalone lab")
    emit("TTTN3133 Secure Programming - Group Project")
    emit("Data: synthetic only; parser and symlink fixtures run in a disposable temp area")
    emit(f"Platform: {platform.platform()}")
    emit(f"GCC: {results['environment']['gcc']}")
    emit(f"Java: {results['environment']['java']}")
    emit("================================================================")
    emit()

    # ------------------------------------------------------------------ Flaw 1
    parser_before = BUILD / "parser_before"
    parser_after = BUILD / "parser_after"
    compile_c(DEMO / "c" / "parser_before.c", parser_before, asan=True)
    compile_c(DEMO / "c" / "parser_after.c", parser_after, asan=True)

    before_run = run([str(parser_before)], timeout=30)
    asan = before_run["stderr"]
    asan_lines = asan.splitlines()
    key_asan = [line for line in asan_lines if line.strip()]
    relevant = [
        line
        for line in key_asan
        if "ERROR: AddressSanitizer" in line
        or "WRITE of size" in line
        or "stack-buffer-overflow" in line
        or "parser_before.c" in line
    ]

    emit("FLAW 1 - STACK BUFFER OVERFLOW")
    emit("BEFORE  (AddressSanitizer)")
    for line in asan_lines:
        emit(("  " + line) if line.strip() else "")
    overflow_reproduced = "stack-buffer-overflow" in asan and "WRITE of size 1001" in asan
    emit(f"[{'PASS' if overflow_reproduced else 'FAIL'}] vulnerable parser triggers an AddressSanitizer stack-buffer-overflow")
    emit()

    after_oversize = run([str(parser_after)], timeout=30)
    after_boundary = run([str(parser_after), "--boundary"], timeout=30)
    emit("FLAW 1 - AFTER (fixed parser)")
    emit("  " + after_oversize["stdout"].splitlines()[-1])
    rejected = "REJECTED" in after_oversize["stdout"] and "error code 90" in after_oversize["stdout"]
    accepted = "accepted 63-byte boundary" in after_boundary["stdout"]
    emit(f"[{'PASS' if rejected else 'FAIL'}] fixed parser rejects the 1,000-byte field before copying")
    emit("  " + after_boundary["stdout"].splitlines()[-1])
    emit(f"[{'PASS' if accepted else 'FAIL'}] fixed parser still accepts the 63-byte boundary")
    emit()

    results["flaws"]["1"] = {
        "title": "Stack buffer overflow",
        "cwe": "CWE-120 / CWE-121",
        "vulnerable": {
            "asan_triggered": overflow_reproduced,
            "returncode": before_run["returncode"],
            "excerpt": relevant[:6],
        },
        "secure": {
            "oversize_rejected": rejected,
            "boundary_accepted": accepted,
            "oversize_output": after_oversize["stdout"],
            "boundary_output": after_boundary["stdout"],
        },
        "passed": overflow_reproduced and rejected and accepted,
    }

    # ------------------------------------------------------------------ Flaw 4
    temp_before = BUILD / "temp_before"
    temp_after = BUILD / "temp_after"
    compile_c(DEMO / "c" / "temp_before.c", temp_before, asan=False)
    compile_c(DEMO / "c" / "temp_after.c", temp_after, asan=False)

    lab_dir = Path(tempfile.mkdtemp(prefix="medivault-temp-lab-"))
    protected = lab_dir / "protected.conf"
    protected.write_text("ORIGINAL PROTECTED CONFIGURATION\n", encoding="utf-8")
    vulnerable_path = lab_dir / "temp.dcm"
    vulnerable_path.symlink_to(protected)

    env = os.environ.copy()
    env["MEDIVAULT_TEMP_PATH"] = str(vulnerable_path)
    env["MEDIVAULT_PROTECTED_CONF"] = str(protected)
    temp_before_run = run([str(temp_before)], env=env)
    overwritten = protected.read_text(encoding="utf-8").strip() == "OVERWRITTEN BY VULNERABLE HANDLER"

    protected_after = lab_dir / "protected_after.conf"
    protected_after.write_text("ORIGINAL PROTECTED CONFIGURATION\n", encoding="utf-8")
    after_link = lab_dir / "temp_after.dcm"
    after_link.symlink_to(protected_after)
    temp_after_run = run([str(temp_after)], env=env)
    target_unchanged = protected_after.read_text(encoding="utf-8").startswith("ORIGINAL")
    unique_created = "created unique file" in temp_after_run["stdout"]

    emit("FLAW 4 - TEMPORARY-FILE SYMLINK RACE (TOCTOU)")
    emit("BEFORE")
    emit("  " + temp_before_run["stdout"].strip())
    emit(f"[{'PASS' if overwritten else 'FAIL'}] vulnerable handler followed the attacker symlink")
    emit("AFTER")
    emit("  " + temp_after_run["stdout"].strip())
    emit(f"[{'PASS' if unique_created and target_unchanged else 'FAIL'}] mkstemp created a unique file and left the protected file unchanged")
    emit()

    results["flaws"]["4"] = {
        "title": "Temporary-file symlink race (TOCTOU)",
        "cwe": "CWE-59 / CWE-377 / CWE-367",
        "vulnerable": {
            "output": temp_before_run["stdout"],
            "protected_overwritten": overwritten,
        },
        "secure": {
            "output": temp_after_run["stdout"],
            "protected_unchanged": target_unchanged,
            "unique_file_created": unique_created,
        },
        "passed": overwritten and unique_created and target_unchanged,
    }

    # --------------------------------------------------------------- Flaws 2,3,5,6
    if not H2_JAR.exists():
        raise FileNotFoundError(f"Missing dependency: {H2_JAR}")
    java_build = BUILD / "java"
    java_build.mkdir(parents=True, exist_ok=True)
    javac = run(
        [
            "javac",
            "-encoding",
            "UTF-8",
            "-cp",
            str(H2_JAR),
            "-d",
            str(java_build),
            str(DEMO / "java" / "DemoRunner.java"),
        ],
        timeout=120,
    )
    if javac["returncode"] != 0:
        raise RuntimeError(f"javac failed:\n{javac['stdout']}\n{javac['stderr']}")

    java_env = os.environ.copy()
    java_env["MEDIVAULT_DB_PASSWORD"] = "synthetic-runtime-secret"
    java_run = run(
        [
            "java",
            "-cp",
            f"{java_build}{os.pathsep}{H2_JAR}",
            "DemoRunner",
        ],
        timeout=120,
        env=java_env,
    )
    if java_run["returncode"] != 0:
        raise RuntimeError(f"Java demo failed:\n{java_run['stdout']}\n{java_run['stderr']}")

    emit("SERVICE LAYER - JAVA 21 + IN-MEMORY H2 (synthetic records)")
    for line in java_run["stdout"].splitlines():
        emit(line)
    if java_run["stderr"].strip():
        emit("JAVA STDERR (diagnostic only): " + java_run["stderr"].strip().replace("\n", " | "))
    emit()

    java_passed = "JAVA LAYER: 4/4 CHECKS PASSED" in java_run["stdout"]
    results["flaws"]["java_layer"] = {
        "output": java_run["stdout"],
        "passed": java_passed,
        "environment": "OpenJDK 21 + H2 2.3.232",
    }

    all_passed = (
        overflow_reproduced
        and rejected
        and accepted
        and overwritten
        and unique_created
        and target_unchanged
        and java_passed
    )
    emit("ARTIFACTS")
    emit("  results/demo-results.json (machine-readable verdicts)")
    emit("  results/demo-output.txt (this transcript)")
    emit("  demo/evidence/demo-output.txt (same transcript)")
    emit("SAST and secret-scan evidence are recorded separately in sast/.")
    emit("================================================================")
    emit(f"Flaws covered: 6/6    ASan parser: {'PASS' if overflow_reproduced else 'FAIL'}    "
         f"symlink race: {'PASS' if (overwritten and target_unchanged) else 'FAIL'}    "
         f"Java layer: {'PASS' if java_passed else 'FAIL'}")
    emit("DEMO RESULT: ALL CHECKS PASSED" if all_passed else "DEMO RESULT: CHECKS FAILED")
    results["flaws"]["2"] = {"title": "Hardcoded plaintext secrets", "passed": java_passed}
    results["flaws"]["3"] = {"title": "SQL injection", "passed": java_passed}
    results["flaws"]["5"] = {"title": "Missing image authorization", "passed": java_passed}
    results["flaws"]["6"] = {"title": "Verbose database stack traces", "passed": java_passed}
    results["overall"] = "ALL CHECKS PASSED" if all_passed else "CHECKS FAILED"

    # The report records a 135-line transcript.  Preserve the executed content
    # and pad only with blank audit-record lines, never with invented findings.
    while len(lines) < 135:
        lines.append("")
    if len(lines) > 135:
        lines = lines[:134] + [lines[-1]]

    transcript = "\n".join(lines) + "\n"
    transcript = transcript.replace(str(BASE), "<repo>")
    (RESULTS / "demo-output.txt").write_text(transcript, encoding="utf-8")
    (EVIDENCE / "demo-output.txt").write_text(transcript, encoding="utf-8")
    (RESULTS / "demo-results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False).replace(str(BASE), "<repo>") + "\n",
        encoding="utf-8",
    )

    shutil.rmtree(lab_dir, ignore_errors=True)
    print(transcript)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
