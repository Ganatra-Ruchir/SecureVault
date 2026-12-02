# SecureVault Nexus: personal security center

Start with securevault-nexus or python nexus_desktop.py. One dashboard
links six practical workflows. Vault, Ready and investigation run in separate
local processes using a fixed workspace allowlist, no user-provided command
arguments. They retain their existing explicit file-selection and security
boundaries; closing Nexus does not close or lock a child. Open children
separately and close them when finished.

Device review is opt-in. On Windows a fixed local PowerShell query reads
the ActiveStore firewall profiles, and the existing inactivity-lock policy
reader checks one documented setting. No elevation, remote queries or policy
changes. Failure or unsupported platforms are not verified. A configuration
is not proof of effective network protection. Other device checks are manual.

Scam review parses pasted HTTP(S) URL structure locally without resolving,
visiting, fetching or retaining it. No raw URL in results; clear input after
inspection. Structural indicators are incomplete and absence is not safety.
The warning-sign checklist uses user choices, never message text. No phishing
detection accuracy claim. Privacy/family page is session-only manual guidance,
not permission enumeration, monitoring, parental controls or a security score.

References:
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile
- https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams
- https://support.microsoft.com/en-us/windows/privacy/windows-privacy-settings-that-apps-use

Unsigned experimental preview. Independent human testing, comprehensive
device support, browser integration, independent audit and trusted signing
are outstanding. Existing ML experiments remain research-only.

The Action plan tab combines current-session observations into a prioritized
set of next steps. Export is explicit, new-file-only, and omits URLs and
individual policy values. The plan may still imply that a review is needed;
share it only intentionally. There is no security score. Review history is separately captured and encrypted only on explicit request.
Windows policy queries run off the GUI thread and distinguish NotConfigured
from disabled. The Windows executable path is derived from the system API,
and frozen child processes use an independent PyInstaller environment.

## Repeatable review cycle

History records UTC capture time, coarse device and link statuses, counts of
self-reported privacy reviews and warning signs, and the result of an explicit
pairwise file comparison. No raw URL, policy values, filenames, paths or
fingerprints are stored. Up to 52 records per encrypted history file; capture,
save and open are explicit, no automatic collection or overwrite. Old records
never repopulate live device or scam results. History is authenticated but not
proof of freshness or externally attested. Compare two selected local files
up to 64 MiB each, reject same-file aliases and compare SHA-256 plus size.
A match establishes selected bytes only, not backup provider origin or safety.

Compact home layout uses a shared status/action row per card and shorter
navigation spacing. Regression tests require full requested button height.
History shows warning-sign counts as self-reported observations.

## Document safe

Protect a single explicitly selected document up to 16 MiB in a new SVXFILE1
envelope. An independent passphrase derives the Fernet key with a random salt
using existing PBKDF2-HMAC-SHA256 parameters. Authentication and an encrypted
size/digest header are checked before recovery. No source filename or path
stored. Verification writes no plaintext. Recovery requires a separate new
filename and explicit acknowledgement that output is plaintext. No overwrite,
recursive scanning, automatic encryption, deletion or background operations.
Original documents remain unchanged and unprotected by this copy operation.
Local storage must support hard-link no-clobber publication. A failed readback
can leave a new output; inspect before retrying. Memory is not securely wiped;
OS swap, backups and filesystem permissions are outside the guarantee.
Independent audit and user trials remain outstanding.

## Portable emergency document kit

Choose Safe → Emergency kit. Explicitly select 1–30 documents (16 MiB each,
32 MiB combined). A single independent passphrase protects the authenticated
archive. Portable numbered filenames are sanitized and stored only inside
the encrypted archive. Verify authenticates all records and shows names and
sizes without writing plaintext. Recover all authenticates the entire archive
before creating a fresh directory in a chosen private parent, never overwrites
or automatically opens a file. Recovery is not transactional across files:
partial failures report the count verified and the new plaintext folder.
Passphrase rotation creates a new envelope; old copies remain usable with
old passphrases. Keep the original kit and passphrase separately. Memory,
filesystem permissions, OS backups and malicious local filesystem races are
outside the guarantee. No independent audit, authenticity signature or
complete-backup assurance.

## Personal recovery rehearsal

Open Recovery rehearsal from Overview. Six generic preparedness questions
with yes/no/unknown answers and four fixed hypothetical scenarios. Results
separate self-reported readiness, practice needs and unknowns; they never
verify actual account access or predict recovery. The exercise is tabletop:
no real device loss, account logout, erase or security changes. No account
identifiers, dependency maps or secrets. Answers remain in the window and
are never saved. An optional blank scenario-specific practice plan includes
no personal responses. Existing emergency response and backup practice
remain accessible from the rehearsal window. Automated tests enumerate all
729 answer combinations for each of four scenarios (2,916 evaluations).
Independent usability validation remains outstanding.

## Message review assistant

Explicit single-message English review with broad consumer warning indicators,
plain-language explanations and independent verification advice. No inbox
access, remote model, URL visits, raw message output, or stored messages.
Input is cleared after inspection (not secure memory erasure). Absence of
indicators is inconclusive. Rule-based, not a trained AI. The external
benchmark evaluates fixed rules on normalized deduplicated historical UCI
SMS Spam Collection (Almeida and Gómez Hidalgo, 2012, DOI 10.24432/C5CC84,
CC BY 4.0). Spam/ham is not scam/legitimate. CI downloads the fixed public
source, records corpus SHA-256, aggregate confusion matrix, precision, recall,
F1, false-positive rate and always-ham accuracy. No fitting or tuning and
no message-level output. Corpus SHA-256 is pinned; an altered corpus fails closed. The same benchmark can be run without network access using --dataset-zip with the original UCI zip. Invalid inputs remain in the denominator and are counted as not flagged. Unicode NFKC/casefold applies to wording only; original URL text is parsed, up to ten links, and unreviewed additional links are explicitly noted. Near-duplicate campaign leakage is not controlled; this remains a historical rule baseline, not independent modern validation.
No modern phishing validation or claims of fraud-detection accuracy.
Guidance: https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams
