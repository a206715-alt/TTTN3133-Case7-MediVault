# MediVault — Case Study 7 Security Demo

**TTTN3133 Secure Programming · Group Project · Case Study 7 · Semester 1, 2026/2027**

**Interactive HTML page:** https://a206715-alt.github.io/TTTN3133-Case7-MediVault/  
**GitHub repository:** https://github.com/a206715-alt/TTTN3133-Case7-MediVault

This repository is the group's Case Study 7 submission for **MediVault Diagnostic Imaging & DICOM Medical Vault**, an enterprise radiology and clinical file-management system. It packages the final report, slides, speaker script, a runnable six-flaw security lab, secure reference code, SAST/secret-scan evidence and the test plan. The supplied case-study content is kept unchanged; the repository adds the reproducible lab and evidence around it.

> ⚠️ **Educational code only.** The `demo/` tree intentionally contains vulnerable
> patterns for local lab use. Do not deploy any demo file to a network or
> production system. All data, credentials and study identifiers in this
> repository are synthetic. No hospital system or real patient information was
> accessed.

## Group

| Matric | Member | Contribution | Primary focus |
|---|---|---|---|
| A207032 | Shizhe | 50% | Architecture, DFD/STRIDE, Flaws 1 and 4, Docker/lab evidence |
| A206715 | Zhang Kaiyuan | 50% | Web/database security, Flaws 2, 3, 5 and 6, SAST and CWE/OWASP mapping |

Both members contributed equally. The written report, slides and speaker script
remain the group's final narrative; see [Deliverables](#deliverables).

## What is inside

```text
src/secure/                 7 production-style secure reference files
  dicom_parser.c            F1  length-aware parser; rejects oversize fields
  dicom_tempfile.cpp        F4  mkstemp()/descriptor-based temporary file
  SecretsLoader.java        F2  runtime secret loading; no credential in source
  StudySearchController.java F3 prepared statements; bound parameters
  ImageDownloadController.java F5 object-level authorization
  ErrorHandler.java         F6  generic response + correlation ID
  app.config                F2  configuration template with runtime references

demo/                       isolated before/after lab (do not deploy)
  c/parser_before.c         intentional strcpy fixture for AddressSanitizer
  c/parser_after.c          fixed length-checked parser
  c/temp_before.c           predictable temp path / symlink-following fixture
  c/temp_after.c            unique mkstemp() temporary file
  java/DemoRunner.java      F2, F3, F5 and F6 against in-memory H2
  evidence/demo-output.txt  135-line executed transcript
  evidence/                 lab evidence and figure references
  lib/h2-2.3.232.jar        synthetic in-memory database dependency

run_demo.py                 reproducible lab orchestrator
results/demo-results.json   machine-readable six-flaw verdicts
results/demo-output.txt     console transcript
sast/run_sast.py            Semgrep + Gitleaks runner and summary builder
sast/                      raw scanner JSON, rule-set metadata and summary
docs/                       final report, slides, scripts, HTML, SAST audit
assets/                     DFD and six flaw figures extracted from the report
tests/security_test_plan.md reference checks and production acceptance backlog
compose.yaml                isolated Docker environment for the lab
config/.env.example         runtime secret template (no real credentials)
```

## Deliverables

| Deliverable | File |
|---|---|
| Group report | [TTTN3133_GroupProject_MediVault_Report.docx](docs/TTTN3133_GroupProject_MediVault_Report.docx) · [PDF](docs/TTTN3133_GroupProject_MediVault_Report.pdf) |
| Presentation | [TTTN3133_GroupProject_MediVault_Slides.pptx](docs/TTTN3133_GroupProject_MediVault_Slides.pptx) · [PDF](docs/TTTN3133_GroupProject_MediVault_Slides.pdf) |
| Speaker script | [TTTN3133_GroupProject_MediVault_SpeakerScript.docx](docs/TTTN3133_GroupProject_MediVault_SpeakerScript.docx) · [PDF](docs/TTTN3133_GroupProject_MediVault_SpeakerScript.pdf) |
| Live demo script | [TTTN3133_GroupProject_MediVault_LiveDemoScript.docx](docs/TTTN3133_GroupProject_MediVault_LiveDemoScript.docx) · [PDF](docs/TTTN3133_GroupProject_MediVault_LiveDemoScript.pdf) |
| Interactive HTML page | [docs/index.html](docs/index.html) · [docs/interactive.html](docs/interactive.html) |
| SAST audit | [docs/SAST_AUDIT_REPORT.md](docs/SAST_AUDIT_REPORT.md) · [sast/SAST_REPORT.md](sast/SAST_REPORT.md) |
| Security test plan | [tests/security_test_plan.md](tests/security_test_plan.md) |

The project request excludes video files. The repository therefore contains the
report, deck, scripts, figures, lab transcript and scanner evidence, but no
video gallery or code-walkthrough recordings. The supplied report and slides are
included without rewriting their content.

## Run the demonstration

The lab compiles and runs the C/C++ fixtures under AddressSanitizer and then runs
the Java/H2 service layer. It writes the transcript to
`demo/evidence/demo-output.txt` and `results/demo-output.txt`, and the structured
result to `results/demo-results.json`.

### Native Linux / WSL

Prerequisites: GCC 13, OpenJDK 21, Python 3.10+ and the supplied H2 jar.

```bash
python3 run_demo.py
```

The environment used for the checked-in evidence was Ubuntu 24.04 with GCC
13.3.0 and OpenJDK 21.0.13.1.

### Isolated Docker environment

```bash
docker compose build demo
docker compose run --rm demo
```

On Windows, `run_demo.py` delegates to `docker compose run --rm demo`, so the
ASan and POSIX symlink tests still execute in one Linux environment. The
`run-demo.bat` shortcut builds the image first and then runs the lab. The
speaker script's live-demo instructions assume the image has already been built;
`compose.yaml` uses `network_mode: none` at run time.

### Expected summary

| Flaw | Vulnerability | Before | After |
|---|---|---|---|
| 1 | Stack buffer overflow | ASan reports `stack-buffer-overflow`, `WRITE of size 1001` into a 64-byte buffer | 1,000-byte field rejected with error 90; 63-byte boundary still accepted |
| 2 | Hardcoded secrets | Plaintext synthetic credential is usable from source/config | Environment-injected credential, masked in output |
| 3 | SQL injection | `' OR '1'='1' --` returns `[MV-S-1001, MV-S-2001, MV-S-3001]` | Prepared statement returns `[]` |
| 4 | Symlink race (TOCTOU) | Predictable path follows the attacker symlink and overwrites `protected.conf` | `mkstemp()` creates a unique file; protected file unchanged |
| 5 | Missing authorization | A non-assigned study is released to an authenticated doctor | Assignment lookup denies the request with zero image bytes |
| 6 | Verbose errors | H2 exception exposes SQL, schema and stack frames | Generic JSON response plus correlation ID |

The final transcript line is **`DEMO RESULT: ALL CHECKS PASSED`**. The four H2
checks run in the same Java process (`4/4`). Flaws 1 and 4 are executed as
compiled C fixtures and are the reason for the two C files on the secure side.

## SAST and secret scanning

The production-style baseline (`src/secure/`, seven files) has **zero Semgrep
findings** with `p/security-audit` under Semgrep OSS **1.188.0**. The controlled
demo corpus (five files) has **one intentional finding**: the `strcpy` at
`demo/c/parser_before.c:20`. Gitleaks **8.30.1** found **zero working-tree
leaks**. No `.git` history was available for the reference audit.

```bash
python3 sast/run_sast.py
```

The helper writes:

- `sast/semgrep-src-security-audit.json`
- `sast/semgrep-demo-security-audit.json`
- `sast/gitleaks-full.json`
- `sast/sast-summary.json`

The group's report also records the equivalent Docker scanner commands. The
custom Java SQL builder used for Flaw 3 is not followed by the stock Semgrep
rules; that limitation is recorded rather than hidden, and the H2 runtime lab
confirms both the injection and the bound-parameter fix. Flaw 5 is an absence of
an authorization check, so it is confirmed by the runtime lab and manual review.
See [docs/SAST_AUDIT_REPORT.md](docs/SAST_AUDIT_REPORT.md) for the full triage.

## Notes on the reconstruction

- The supplied case describes MediVault's mechanisms, endpoints and impacts, but
  not a complete hospital codebase. This repository is a focused reference lab,
  not a reconstruction of a production PACS.
- Flaw 1 is reproduced with the supplied 1,000-byte patient-name trigger and a
  64-byte destination. The fixed parser rejects the field rather than silently
  truncating a clinical identifier.
- Flaw 3 uses H2 in memory with synthetic study rows. Flaws 5 and 6 use
  synthetic users, assignments and a missing-table exception.
- Flaw 4 uses a POSIX symlink in a disposable temporary directory. The lab
  follows the attacker-controlled link only in the intentionally vulnerable
  fixture.
- The Java reference units compile against JDBC and do not require a live
  database for the static/reference check. The runner uses H2 2.3.232 for the
  executed demonstrations.
- The original hospital repository, DICOM library, deployment topology and
  production database were not supplied. Parser fuzzing and end-to-end
  production integration have **not** been completed. The full production
  acceptance list is in [tests/security_test_plan.md](tests/security_test_plan.md).

## Academic integrity and data handling

All patient, study, user and database values in the lab are synthetic. The
plaintext credential in the vulnerable demo is a lab fixture, not a live secret;
the fixed path loads credentials from protected runtime state. The final report
contains the group's own AI-usage disclosure, and the written report, slides and
speaker script are the authoritative statement of the project's scope,
limitations and contribution split.

## Evidence figures

![MediVault data-flow diagram with trust boundaries](assets/medivault_dfd.png)

![Executed standalone lab evidence excerpt](assets/executed-lab-evidence.png)
