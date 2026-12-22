# Windows Server 2022 README contract

## Quick start

From a checkout on a disposable Windows Server 2022 host, run this command in the repository root.

```cmd
powershell.exe -NoProfile -NonInteractive -File tests\readme\Test-Readme.ps1
```

Requires Windows PowerShell 5.1 Desktop, server product type 2 or 3, and build 20348. The hosted job uses a standalone server with local accounts. A DC has a different account store and is outside this test suite. Exit 0 means every assertion passed. Exit 1 means an assertion or execution failed. An expected README error is a passing test only when both the child process exit code and JSON status match. A conflict is a finding with a successful process exit.

The suite runs the production single-file script with `-ParseReadmeOnly -ReadmeJson` and consumes its output. It reads the normalized UTF-8 source fingerprint before allowing execution. Review the pre-parser initialization, invocation paths and selected function bodies after production changes, then refresh the fingerprint. The baseline is production commit `8da0a4e82dc478518916433ec3e83fb4d51e600e`.

## Original synthetic scenarios

| Fixture | Expected behavior |
| --- | --- |
| `ccs/Desktop/Scenario README.html` | Separate the bold role headings below the combined title. Keep dotted names, strip the self annotation, redact standalone and inline password markers. Protect print, DNS and the FTP service required by a prose sentence. |
| `lists/Documents/README.txt` | Parse bracketed admin and user lists. Map OpenSSH and exclude DNS, which the scenario explicitly says is unnecessary. |
| `qualified/README.txt` | Preserve domain-qualified identities and the accented character, with separate role lists. A local user deliberately shares a leaf name with the domain admin. Text and HTML fixtures check out as UTF-8 with CRLF on all platforms. |
| `ambiguous/README.txt` | A single identity in both roles makes both account lists unusable. |
| `incomplete/README.txt` | An admin-only list leaves users unknown. A synthetic live user omitted from that list must never be flagged as unauthorized. |
| `redaction/README.txt` | An unmapped service containing an inline fake password must keep its synthetic marker out of all output, including diagnostic notes. |
| `shortcuts/` | Expand the local template to a file URI inside a random temporary directory. Discover that saved HTML. A second disagreeing text file must yield a conflict until explicitly selected. Reject the reserved remote URL offline. |
| Runtime byte fixtures | Reject both zero length and NUL-containing files with an explicit error. |

The child process exposes the synthetic Public Desktop to discovery and hides other candidate directories through a scoped directory probe. Source files and synthetic payloads are read as data. For the comparison case the suite loads the reviewed production function and supplies in-memory account getters. For service impacts it feeds production parser firewall keywords to the real protection predicate. The script also compares snapshots of service startup modes, persistent firewall profile defaults, local account enabled flags and administrator membership before and after inspection. Snapshots and parser output stay out of CI logs.

The suite does not establish behavior on Server Core, domain controllers, or installed optional roles. It exercises service-preservation decisions without performing firewall, account, or service remediation. Snapshots cover selected settings and cannot establish machine-wide immutability.
