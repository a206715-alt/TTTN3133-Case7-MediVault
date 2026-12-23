# MediVault security test plan

This plan covers the six Case Study 7 flaws and the production-style controls in
`src/secure/`. The standalone reference lab has been executed; the production
acceptance tests below remain the deployment backlog because the original
hospital codebase and running MediVault instance were not supplied.

## Scope and safety

Use synthetic DICOM data, synthetic patient/study identifiers and a disposable
local environment only. Do not point any test at a hospital PACS, clinical
database or real patient image store. The deliberately vulnerable fixtures are
for local analysis; they are not deployment artifacts.

## Reference-lab checks already executed

| ID | Flaw | Reference evidence | Result |
|---|---|---|---|
| R01 | F1 - stack buffer overflow | `demo/c/parser_before.c` under AddressSanitizer; `demo/c/parser_after.c` rejects the 1,000-byte field | PASS |
| R02 | F1 - boundary behaviour | `parser_after --boundary` accepts a 63-byte field | PASS |
| R03 | F4 - symlink race | `demo/c/temp_before.c` follows the pre-created symlink; `temp_after.c` uses `mkstemp()` | PASS |
| R04 | F2 - hardcoded secret | `DemoRunner` prints the synthetic plaintext before path and the environment/masked after path | PASS |
| R05 | F3 - SQL injection | H2 result is 3 studies before and 0 after prepared-statement binding | PASS |
| R06 | F5 - missing authorization | H2 assignment check returns an image before and denies with zero bytes after | PASS |
| R07 | F6 - verbose errors | H2 exception leaks SQL/schema/stack before; generic JSON + correlation ID after | PASS |

Machine-readable evidence: `results/demo-results.json` and
`results/demo-output.txt`. The full supporting transcript is duplicated at
`demo/evidence/demo-output.txt`.

## Production acceptance backlog

| Test ID | Test scenario | Expected secure result | Status |
|---|---|---|---|
| T01 | DICOM header length at the boundary and over the limit | Valid boundary accepted; over-limit input rejected safely; no crash | Reference lab executed; production pending |
| T02 | Search input containing SQL metacharacters/tautology | Input treated as a value; result scope remains authorized | Reference lab executed; production pending |
| T03 | Scan source/build artifacts for credentials | No live secrets detected; any historic exposed secret rotated | Working-tree scan executed; production/history pending |
| T04 | Pre-create a symlink at the former predictable temp path | Service uses a unique exclusive file and does not modify the symlink target | Reference lab executed; production pending |
| T05 | Authenticated doctor requests a study not assigned to them | 403 or privacy-preserving 404; zero image bytes returned; event audited | Reference lab executed; production pending |
| T06 | Trigger a database exception through invalid request | Generic response with correlation ID; no stack trace/schema/path/SQL exposed | Reference lab executed; production pending |
| T07 | Fuzz the DICOM parser with malformed and oversized files | Parser rejects invalid input within resource limits; sanitizer reports no memory errors | Outstanding |
| T08 | Run SAST and secret scanning | Findings triaged; no unresolved critical/high finding before release | Working tree executed; CI pending |

## Test design notes

- **F1:** Exercise lengths 0, 1, 63, 64, 65, 1000 and random binary field data.
  The fixed parser must fail closed and must not truncate an identifier into a
  different valid identifier.
- **F2:** Test missing, empty, rotated and overprivileged credentials. The
  application must fail closed without logging the secret value.
- **F3:** Test quote, comment, UNION, stacked-query and case-varying payloads.
  The query must bind values; identifiers must be chosen from an allowlist.
- **F4:** Run on the POSIX target, not a shared Windows temp directory. Verify
  ownership, mode, unique naming and descriptor-based writes.
- **F5:** Test assigned, unassigned, unknown, already-deleted and another
  clinician's study identifiers. Use the same response shape for unknown and
  unassigned objects if enumeration protection is required.
- **F6:** Assert the response body contains no SQL, schema, driver class,
  filesystem path, credential, PHI or raw stack frame. Confirm the correlation
  ID can be looked up in restricted logs.
- **T07:** Fuzzing is not complete. Do not describe the parser as robust until a
  dedicated fuzzing campaign has run against the actual production parser.
