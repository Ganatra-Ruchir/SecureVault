# SecureVault Sentinel: next-generation engineering gates

Architecture decision: retain the current Python/Tkinter application until
new interfaces, migration and recovery guarantees have been tested. Sentinel
is a working generation name, not a released product. The supplied ChatGPT
and Gemini reviews inform this roadmap; Gemini did not inspect the repository.
Targets below are proposed acceptance gates, not current verified results.

## Phase 0: trustworthy baseline
- Reconcile overlapping message-review PRs #15 and #16 in #16; retain bounded
  original URL parsing and Unicode wording normalization. Close superseded PR
  only after the canonical implementation is reviewed.
- Pin historical corpus content and support local aggregate-only evaluation.
- Freeze release dependencies, require reviewed CI, add SBOM and security gates.
- Document threat model and distribution status; no assertion of certification.

## Phase 1: secure foundation
- Versioned, typed evidence/action/case contracts; explicit consent and
  observed/reported/inferred/unknown states. No secret collection or account
  access. Separate raw input from retention.
- Design a least-privilege local broker and parser isolation before migration.
- Preserve independent existing encrypted copies; use reviewed cryptographic
  libraries and migration tests. Do not silently replace formats or delete data.
- Test crash recovery, storage limits and filesystem races.

## Phase 2: useful decision support
- One entry point for manual review of selected content; no automatic URL
  navigation, inbox access, surveillance or unapproved remediation.
- Evidence-backed plain-language action, uncertainty and optional case saving.
- Research data governance and campaign/time disjoint evaluation before
  model fitting. Historical SMS spam is not modern scam ground truth.
- Measure per-language recall, FPR, calibration, coverage, and confidence
  intervals on a locked independent set. Target recall >=90% and FPR <=1%
  only when sufficiently supported by independent modern evidence.
- Explore multilingual compact models only after licensing and dataset
  provenance review; never substitute synthetic samples for external validation.

## Phase 3: integrated protection and recovery
- Explicit document/backup verification, privacy-preserving incident
  follow-through, readable emergency plans and accessible UI.
- Bound streaming encrypted formats, non-destructive migration, independently
  assessed recovery drills. No automatic secrets sharing.
- Keep recovery assistance defensive and self-assessed; do not produce
  account-takeover or exploit paths.

## Release gate
No claim of production readiness or 9.5/10 without independent security
review, trusted signed releases, real user outcomes and validated detection.
Do not claim same-user malware immunity, absolute memory erasure or rollback
detection without an external trust anchor.

### First foundation slice (implemented in review branch)
A versioned closed-vocabulary session evidence contract replaces the Nexus
action-plan projection. Message/link signals remain inferred or unknown;
device policy observations are limited to observed configuration; user
responses remain reported. Action IDs are deterministic and link only to
available evidence sources. Evidence details show timestamp and provenance;
exports are fixed text. No raw artifacts, arbitrary strings, secret access,
persistence, case journal, isolated broker, or cryptographic migration yet.
The existing history format and legacy workspace APIs are unchanged.

### Case checkpoints and release evidence
Incident cases explicitly save up to 40 coarse evidence checkpoints and
self-reported action completions in a new authenticated encrypted file. Opening
never mutates the live session; no raw artifacts or personal labels. This is
not an immutable ledger or externally anchored rollback protection. Existing
Fernet/KDF and no-clobber filesystem boundaries remain unchanged.
CI runtime dependencies use exact observed passing versions in
requirements-ci.txt; security CI emits a CycloneDX runtime SBOM and a separate
medium-severity static review report. High/high findings remain gating.
Version pins are not hash locks. Build tools, actions, platform images,
branch protection, signing and independent review remain outstanding.

### Opt-in SV3 migration preview
SV3 is a fixed-version Argon2id (64 MiB, 3 iterations, 4 lanes, random 16-byte
salt, 32-byte output, fixed associated data) Fernet format. Parameters follow
the RFC 9106 memory-constrained recommended profile. The existing cipher
and whole-file size cap remain unchanged. CLI migration authenticates a source
legacy/SV2/SV3 vault and publishes a new no-clobber copy only; source and
legacy salt are preserved. SV3 supports ordinary unlock, mutation, backup,
restore and rotation without downgrade. Older builds cannot read SV3.
No automatic migration, hardware-backed key isolation, process broker,
streaming storage or independent cryptographic audit is claimed.
Reference: https://www.rfc-editor.org/rfc/rfc9106.html
The existing-vault locked screen offers the same explicit copy migration.
Unsupported Argon2id or insufficient KDF memory produces a controlled error.

### Durable publication
A shared storage primitive flushes the temporary file before publication,
uses no-clobber linking for new outputs, and flushes the parent directory on
POSIX. Active vault writes verify readback. Post-publication errors are
explicitly uncertain and lock the active session; users must reauthenticate
rather than retry blindly. Windows lacks portable directory flushing in this
implementation. This is not a guarantee against hardware power loss,
untrusted local filesystem races, rollback, or malicious same-user processes.
Fault-injection tests simulate flush errors before and after publication.

### One-shot backup worker
Desktop and CLI backup authentication and explicitly authorized encrypted
restore use a spawned local process with a bounded aggregate response and
30-second timeout. No credentials or raw contents returned; passphrase is
transferred through multiprocessing's private startup channel, not argv or
environment. Timeout/failure may leave an already published encrypted output;
inspect it rather than deleting it. Packaged vault self-tests exercise the
worker. This limits worker lifetime but does not isolate the interactive
vault, secure parent memory, sandbox the OS process or provide a TPM-backed
key. Same-user processes remain outside the threat guarantee.
