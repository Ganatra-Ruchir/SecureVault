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

## Internal cryptographic reliability review

Concrete defects addressed: reads previously accepted nonregular files and
could block on a FIFO; authenticated JSON could contain ambiguous duplicate
keys; legacy mutations did not verify the separate salt snapshot; missing
files could be created in open-only workflows. The core now bounds regular
reads, rejects duplicate/nonfinite JSON, checks the legacy salt on writes,
and exposes explicit open-only mode. Rekey reauthenticates current ciphertext,
uses a fresh salt, and atomically replaces encrypted bytes after complete
validation. A failed reauthentication locks the session. Existing backup
files retain their previous passphrase; explicit legacy rekey migrates to
SV2 without deleting the original salt. Tested with synthetic values only.
Remaining threats: hostile filesystem races, hardlink aliases, unsupported
network filesystems, memory scraping, power-loss durability of directory
entries, independent cryptographic assessment. One instance is not a
thread-safe shared object. Do not claim independent review.

Recovery iteration: explicit create-only versus open-only launch, authenticated
backup verification, new-file-only restore, and readback verification. Regression
coverage includes wrong key, corruption, missing input, existing destination,
failed hardlink publication and locked desktop recovery. These are internal
checks, not an independent cryptographic audit.

CI now independently reads generated manifests within the same build job,
rejects missing/extra files, duplicates and invalid relative paths, and hashes
all bundle files. This is a build-integrity check, not an independent party's
verification or a trusted signature. A malicious party replacing both files
and their manifest remains outside this guarantee.

A full regression run during Ready development exposed acceptance of some
noncanonical truncated Base64 padding in older archive formats. Fernet
authentication itself was not bypassed; byte framing was ambiguous. All
vault and archive readers now require exact canonical URL-safe Base64 before
normal library authentication. Files emitted by this project remain canonical;
externally reformatted tokens may be rejected. Regression tests cover
truncation, excess padding and whitespace. No cryptographic primitive changed.
