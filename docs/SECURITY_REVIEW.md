# Release assurance and independent-review checklist

Automated source/dependency scanners are not independent expert review.
The release remains experimental. Review the exact commit, dependency
inventory and build hashes; inspect local file handling, malformed input
bounds, memory lifetime, archive authentication, backup and restore,
platform file semantics, threat boundaries and model methodology.
No external reviewer has been engaged, and no certification is claimed.

## Windows signing

Portable previews are unsigned. CI produces SHA-256 inventory and checks
the executable Authenticode status; this is not publisher authentication.
Use a verified organizational code-signing certificate or approved signing
service with private key access managed outside this repository. Do not
commit certificates, passwords or keys. Microsoft reference:
https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-sign-a-file
No certificate or paid signing service has been provisioned. Do not bypass
SmartScreen or trust unsigned builds for production data.

Bundle checksums exclude the manifest itself. The automatic audit uses
pip-audit against the inspected Linux runtime dependency inventory and
Bandit's high-severity/high-confidence filter on selected source modules.
Passing these narrow checks is not a comprehensive source or dependency audit,
and does not authenticate the unsigned Windows bundle.
