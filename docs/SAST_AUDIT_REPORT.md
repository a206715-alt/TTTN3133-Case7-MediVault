# MediVault SAST audit and triage

**TTTN3133 Secure Programming · Group Project · Case Study 7**

**Audit date:** 23 December 2026  
**Tools:** Semgrep OSS 1.188.0 (`p/security-audit`), Gitleaks 8.30.1  
**Data:** synthetic source units; no real hospital repository, credentials or PHI

## Scope

The production-style baseline is the seven files in `src/secure/`:

| File | Case-study control |
|---|---|
| `dicom_parser.c` | F1 length-aware DICOM parsing |
| `dicom_tempfile.cpp` | F4 race-free temporary-file creation |
| `SecretsLoader.java` | F2 runtime secret loading |
| `StudySearchController.java` | F3 parameterised study search |
| `ImageDownloadController.java` | F5 object-level authorization |
| `ErrorHandler.java` | F6 generic error handling |
| `app.config` | F2 safe configuration template |

The controlled demo contains five scanned source files:
`demo/c/parser_before.c`, `demo/c/parser_after.c`, `demo/c/temp_before.c`,
`demo/c/temp_after.c` and `demo/java/DemoRunner.java`. The intentionally
vulnerable units are isolated in `demo/`; they are not production code.

Gitleaks was run over the working tree. No `.git` history existed when the
reference audit was recorded, so the assessment does not claim to cover past
commits.

## Results

| Tool and scope | Result | Evidence |
|---|---|---|
| Semgrep 1.188.0 - `src/secure/` (7 files) | 0 findings | `sast/semgrep-src-security-audit.json` |
| Semgrep 1.188.0 - controlled demo (5 files) | 1 intentional finding: `strcpy` at `demo/c/parser_before.c:20` | `sast/semgrep-demo-security-audit.json` |
| Gitleaks 8.30.1 - working tree | 0 leaks | `sast/gitleaks-full.json` |
| Machine-readable summary | 7 secure files, 5 demo files, 1 intentional demo finding, 0 leaks | `sast/sast-summary.json` |

The Semgrep finding in the demo is expected. `parser_before.c` exists solely to
trigger AddressSanitizer for Flaw 1. The production baseline in `src/secure/`
contains no finding.

## Triage

- **Flaw 1 demo finding:** true positive by design, lab-only. The file is
  documented as an intentionally vulnerable fixture and is excluded from the
  production baseline. The fixed parser rejects the same 1,000-byte field before
  copying.
- **Flaw 3 custom Java SQL builder:** the stock Semgrep rules do not follow the
  small custom builder in `DemoRunner.java`; this is not treated as evidence
  that the code is safe. The H2 runtime demo confirms the injection (three
  studies before, zero after prepared-statement binding) and the report records
  the residual limitation.
- **Flaw 5 missing authorization:** missing object-level authorization is an
  absence of a check rather than a dangerous API call. Static rules do not
  reliably prove it; the runtime demo records the assignment check and denial.
- **Secure baseline:** the 7 production-style files produced zero Semgrep
  findings. Gitleaks produced zero working-tree leaks.

## Reproduce

The repository helper runs the same scopes and writes the raw JSON and summary:

```bash
python3 sast/run_sast.py
```

It requires `semgrep` 1.188.0 and `gitleaks` 8.30.1 on `PATH` (or the `SEMGREP`
and `GITLEAKS` environment variables pointing to the executables). The group's
report records the equivalent Docker commands used for the original run.

## Limitations

- The original MediVault repository, DICOM library and production database were
  not supplied. This is a focused reference baseline, not a scan of the hospital
  system.
- No `.git` history was available for this reference audit.
- The stock rules are not exhaustive. Semgrep does not detect the custom Java
  SQL builder or prove the absence of an authorization check; Flaws 3 and 5 rely
  on the executed runtime lab and manual review.
- SAST is not fuzzing and does not replace parser fuzzing, integration testing
  or an authorised production penetration test.
- The secret scan covers the working tree only. A production onboarding should
  also scan every historical commit and rotate any credential ever exposed.

## Related evidence

- [Executed lab transcript](../demo/evidence/demo-output.txt)
- [Machine-readable lab results](../results/demo-results.json)
- [Security test plan](../tests/security_test_plan.md)
- [Case Study 7 report](TTTN3133_GroupProject_MediVault_Report.docx)
- [Case Study 7 slides](TTTN3133_GroupProject_MediVault_Slides.pptx)
