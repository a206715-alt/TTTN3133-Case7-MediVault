# SAST summary

**MediVault Case Study 7 · TTTN3133 Secure Programming**

Semgrep OSS **1.188.0** (`p/security-audit`) scanned **7** production-style files
in `src/secure/`: **0 findings**.

The deliberate demo corpus was scanned separately:

| Target | Files | Findings |
|---|---:|---:|
| `src/secure/` | 7 | 0 |
| `demo/c/*.c` + `demo/java/DemoRunner.java` | 5 | 1 intentional |

The single demo finding is
`c.lang.security.insecure-use-string-copy-fn` at
`demo/c/parser_before.c:20`. That fixture exists to trigger the AddressSanitizer
proof for Flaw 1. It is not part of the production baseline.

Gitleaks **8.30.1** scanned the working tree and found **0 leaks**. No `.git`
history was available at the time of the recorded audit.

The stock Semgrep rules did not follow the custom Java SQL builder; Flaw 3 is
confirmed by the H2 runtime demo. Flaw 5 is a missing authorization check and is
also confirmed by the runtime demo and manual review.

Reproduce:

```bash
python3 sast/run_sast.py
```

Full narrative, commands and limitations:
[docs/SAST_AUDIT_REPORT.md](../docs/SAST_AUDIT_REPORT.md).

Raw evidence:

- `sast/semgrep-src-security-audit.json`
- `sast/semgrep-demo-security-audit.json`
- `sast/gitleaks-full.json`
- `sast/sast-summary.json`
