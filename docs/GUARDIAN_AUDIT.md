# SecureVault Guardian — audit remediation register

Baseline: independent SecureVault Nexus audit dated 2026-12-02, reviewed commit 9c4934a. Its 2.7/10 score is historical, not a score for this branch. The audit describes 30 weaknesses, seven critical, and 32 proposed capabilities. This register is not a certification.

## Status definitions

- Partial: implementation addresses part of the finding; no independent acceptance evidence.
- Open: no qualifying implementation on this branch.
- Separate: work exists in a separate PR and must be reviewed on its own.
- Closed: only after the exact acceptance gate and review pass. No finding is declared closed here.

| ID | Finding | State | Remaining acceptance evidence |
|---|---|---|---|
| W01 | Six English rules | Partial | Independent multilingual model, calibrated bands, fresh test |
| W02 | Misleading accuracy headline | Partial | Fixed-FPR evaluation, PR-AUC, campaign-disjoint holdout, clustered intervals |
| W03 | Indian scams and transactional false alarms | Partial | Audit regressions plus independent real transactional/scam samples |
| W04 | Bare links missed | Partial | PSL-backed tokenizer, Unicode/obfuscation and false-positive suite |
| W05 | Brand lookalikes | Partial | Verified signed domain list, PSL/UTS39, adversarial corpus and direct link UI parity |
| W06 | Fernet and misleading claims | Partial | Context-bound audited record AEAD, correct claims on all surfaces |
| W07 | PBKDF2 default | Partial | Argon2id default with explicit migration, calibrated floors and compatibility |
| W08 | Ten formats, eight secrets | Partial | Reviewed key hierarchy and all legacy import fixtures |
| W09 | Emergency access | Partial | Reviewed threshold recovery, stock-age interop and trustee drills |
| W10 | Hard-link publication on USB | Separate | PR #20 is open; real FAT32/exFAT/SMB failure and crash tests required |
| W11 | Whole-file memory limits | Partial | Streaming authenticated blobs, bounded memory and interrupted writes |
| W12 | One entry per service | Partial | UUID item schema, migrations, multi-account preservation |
| W13 | No browser/phone autofill | Open | Exact-origin consented native messaging and platform tests |
| W14 | Password health | Partial | Guessability, privacy-preserving breach checks, 2FA coverage |
| W15 | Passphrase list unavailable | Open | Licensed bundled verified list and entropy tests |
| W16 | Implicit vault creation | Partial | Explicit creation across CLI/UI/API, tests and migration notes |
| W17 | Secrets in Python memory | Partial | Reviewed native core, memory handling and documented limitations |
| W18 | Rollback protection | Partial | External monotonic witness and replay/restore tests |
| W19 | Device posture gaps | Partial | Read-only OS observations and known-configuration validation |
| W20 | Irrelevant CPU research | Open | Archive research without breaking users; remove from consumer UX |
| W21 | Analyst-only forensics | Partial | Consent-based incident playbooks, redacted evidence exports |
| W22 | Self-reported readiness | Partial | Measured restore and trustee verification drills |
| W23 | Disconnected apps | Partial | Shared lock state, lifecycle and migration tests |
| W24 | Accessibility and language | Partial | Accessible localized UI, manual screen-reader and usability tests |
| W25 | No real-use validation | Open | Honest model card, informed consent, ethical beta |
| W26 | No human review | Partial | Draft PR, external reviewer, enforced branch rules and soak/retest |
| W27 | Weak test assurance | Partial | Regression cases added; coverage, fuzzing, mutation and fault injection still needed |
| W28 | Unsigned releases | Open | Signed release artifacts, pinned dependencies/actions and provenance |
| W29 | Narrow threat model | Open | Reviewed threat model covering scams, coercion, recovery and compromised endpoints |
| W30 | Dead dependency | Open | Verify usage and remove with CI |

## Delivery gates

1. Immediate mitigation: existing Python checker only; do not imply a trained model, trusted sender or safe link. The audit's 13 synthetic messages are regression fixtures, not an independent benchmark.
2. Core: freeze new legacy formats. Specify and externally review key hierarchy, encryption, import-only legacy paths, explicit creation and crash consistency before migration. Preserve original ciphertext; never overwrite legacy vaults.
3. Intelligence: acquire permissioned, deidentified contemporary examples; split by campaign/time before fitting. Report recall at FPR <=1%, transactional FPR <=0.3%, per-language recall, confidence intervals, PR-AUC, calibration and limitations. Target recall >=90%; no claim until measured.
4. Product: consented share input, UPI/QR interpretation without initiating payment, desktop/browser autofill and Android app, local recovery graph, independently reviewed recovery protocol and drills.
5. Assurance: build reproducibility, authenticated releases, accessibility and external audit, independently reviewed pilot.

No network is required for message review. The static brand list is limited and not an authenticity registry. URL strings are never opened. Existing encrypted formats are unchanged in this branch. Review results do not prove fraud or safety. Use synthetic data until the relevant release gates pass.

## Second implementation slice — feature matrix coverage

This table distinguishes working bounded prototypes from full acceptance of the 32 audit capabilities. No proposed feature is closed until its audit acceptance gate is independently demonstrated.

| Feature | Status on Guardian review branch |
|---|---|
| F01 Check this | Partial: paste text and UPI URI plus Android share-text source; QR image, OCR, APK routing not done |
| F02 Multilingual model | Partial: contextual rules only, no trained model |
| F03 Explanations | Partial: fired rule categories and actions; span attribution missing |
| F04 UPI/QR direction | Partial: strict pasted pay URI parser; QR image decoding and curated corpus missing |
| F05 Sender authenticity | Partial: DLT-like format parser only; no authenticity or registry verification |
| F06 Lookalike links | Partial: limited static brand and bare-link checks; PSL/UTS39 missing |
| F07 Payment shield | Partial: manual session risk window; no Android integration |
| F08 Call coach | Partial: five user-selected signals; no call screening |
| F09 APK inspection | Partial: bounded ZIP/static manifest inspection; real APK binary manifest/signature verification pending |
| F10 Signed offline threat packs | Partial: detached Ed25519 verification, expiry and trusted version floor; no distribution or persistent witness |
| F11 Unified vault | Partial: Rust KDF, wrapped random vault key, HKDF collection keys, record AEAD and SQLite prototype. Legacy migration, hardware unlock and application integration pending; separate durability PR #20 |
| F12 Autofill | Partial: native exact origin matching and one-time user-entered MV3 fill; no automated vault autofill or native messaging |
| F13 Passkeys/TOTP/import | Partial: RFC 6238 native TOTP core and Appendix B test vectors; provisioning UI, secure seed storage, passkeys and import/export pending |
| F14 Password health | Partial: offline length, reuse and small obvious-pattern list; no guessability or breach corpus |
| F15 Account blast radius | Partial: user-supplied AND/OR graph with closure; no inference, cut sets or saved vault integration |
| F16 Secure clipboard | Open |
| F17 Streaming documents | Partial: external stock age streaming wrapper and no-clobber readback; integration, crash testing and throughput pending |
| F18 Purpose-bound ID copies | Partial: permanent user-selected raster masks and purpose footer; no PDF/OCR |
| F19 Lifeline | Partial: 2-of-3 SLIP-39 backup prototype; no master-key integration, trustee verification or interoperability audit |
| F20 Measured drills | Partial: stock age restore and trusted SHA-256 comparison |
| F21 Golden-hour response | Partial: user-selected offline response steps; no automatic calls or reporting |
| F22 Evidence bundle | Partial: selected-file hash manifest; timeline, encryption and export workflow pending |
| F23 SIM-swap warning | Open |
| F24 Posture | Partial: five read-only Windows observations; actual machine validation pending |
| F25 Hardening recipes | Open |
| F26 Next-best-action engine | Partial: top-three Windows remediation suggestions; transparent graph/posture/breach prioritization and measured risk reduction required |
| F27 Family guardian | Open |
| F28 Encrypted sync | Partial: signed snapshot checkpoint and conflict decision functions; no pairing, transport, or CRDT |
| F29 Verifiable releases | Open |
| F30 Public evaluation | Partial: hashed prediction harness, fixed threshold, per-type/language aggregate metrics, average precision and ECE. No modern dataset, trained model or independent validation |
| F31 DPDP assistant | Open |
| F32 Accessible multilingual interface | Partial: Android UI strings for ten languages, local Tauri preview; native language review, TTS and accessibility audit pending |

Manual desktop controls in message review are prototypes. They never launch a payment URI, listen to calls, monitor payment apps, collect account credentials or transmit data. The graph currently accepts aliases in JSON; a guided visual editor remains necessary. The prediction harness accepts pseudonymous IDs and scores only; it does not prove campaign independence or calibrate a model. All new changes require CI and review.

## Third implementation slice — Keystone native core

- New Rust workspace and separate Windows/Linux CI workflow; source and tests are pushed. Cargo lockfile, release signing and independent review are still required.
- Fixed Argon2id profiles (256 MiB desktop / 64 MiB mobile), random vault key, context-bound key wrapping, per-collection HKDF, XChaCha20-Poly1305 authenticated records, bounded inputs and zeroizing buffers.
- Experimental SQLite record store with compare-and-swap revisions and authentication of the previous record before replacement. Ciphertext only is passed to SQLite; metadata is not confidential. Not yet an end-user vault or migration path.
- Native tests cover tampering, wrong keys, context substitutions, KDF separation, stale revisions and wrong-key overwrite rejection. These are tests written, not claims of a passing native CI run until results are observed.
- Risk-window retention fixed at exactly 24 hours after the previous CI failure.
- No existing Python vault format, application data or release was changed. External rollback witness, WAL/crash injection, streaming, hardware unlock, legacy import and application integration remain open. See [Keystone draft](KEYSTONE_SPEC.md).

## Fourth slice — native lifecycle and authentication
Explicit create/open APIs, authenticated wrapped-key header, random UUID v4 record IDs, per-record updates and consuming lock. No automatic creation on open. RFC 6238 TOTP code generation with SHA-1/256/512 and standard test vectors. These are native library prototypes, not yet a user-facing vault or a hardware-backed authenticator. No legacy conversion or production claims. CI must validate this exact revision.

Native typed login records now preserve multiple accounts for one service via UUIDs, with bounded metadata pagination and explicit authentication before reading credentials. HTTPS origin matching is conservative, exact and local; it is not autofill or a browser extension. No plaintext serialization is written to disk by the native vault API. Returned decrypted strings are zeroized on drop, but temporary library/compiler copies cannot be ruled out.

## Consolidated implementation batch

- Native CLI: create, import-new, list, add, edit, remove, reveal (explicit terminal confirmation), health, verify. Import is bounded and transactional; legacy credential bridge uses an explicit trusted executable and never writes the source or a plaintext export. Only legacy credential vaults are supported; other formats are not migrated. Native CLI is not a replacement for an audited desktop release.
- Stock age streaming wrapper accepts an explicitly selected executable with a caller-supplied trusted digest, uses exclusive publication and verifies the output bytes. Recovery drill compares decrypted content with a previously trusted hash. Each recipient is an individual decryptor, not threshold Lifeline. Crashes may leave partial destinations; plaintext staging requires a private encrypted local directory.
- Signed pack verifier authenticates detached Ed25519 signatures and checks expiry/version against a caller-provided trust floor. No official signed feed or automatic activation exists.
- ML training entry point uses authorized dataset hashes, temporal gap, disjoint campaign labels, duplicate text rejection and aggregate baseline reporting. No contemporary Indian dataset, trained transformer, deployed model or independent validation supplied.
- Read-only Windows posture checks and evidence manifests. Unknown checks remain unknown, no auto-remediation or uploads.
- Platform prototypes: MV3 activeTab origin comparison with no credential access or network permissions; Android share-sheet review of explicitly shared text, no Internet or background collection permission. Android uses a small separate rule subset; no parity, native vault, QR scan or real-device validation claimed. Source only pending build/device checks.

### Native desktop vertical slice
Separate Tauri 2 desktop preview with local-only bundled UI, explicit create/unlock, credential listing, save/reveal/remove, offline health counts, lock on focus loss and idle checks. It uses the Rust core, not the legacy vault. The preview has not yet been compiled or independently reviewed. Remaining: accessible multilingual UI, onboarding, OS-session lock, device unlock, TOTP provisioning, import UI, browser/Android vault integration, and release signing.

Platform build checks have been added for Tauri, Android, browser syntax and stock-age interoperability. See [preview build instructions](GUARDIAN_BUILD.md) and [model card](../ml/model_card.md). Results must be checked for the exact revision; none constitutes product certification.

## Latest remaining-capability batch

Static APK inspector, image redaction and watermark, signed external checkpoint comparisons, conflict-preserving snapshot decisions, separate 2-of-3 encrypted backup recovery, offline transformer training entry point, Android localized UI and explicit payment warning. None is a substitute for the complete release gates. Training requires a licensed authorized dataset and local model checkpoint; no training or independent evaluation claimed. Android uses manual user-initiated review, not payment interception. No hardware-backed unlock, passkey provider, automated vault autofill, production signing, complete legacy migration or external audit is claimed. UI translations are unreviewed drafts. The optional recovery/masking test job requires the documented dependencies. Tauri icon added; Android SDK lookup fixed after observed CI failures.

Browser preview now includes an explicit, top-frame, same-origin form fill for manually entered synthetic credentials; it does not retrieve vault entries or submit forms. Page scripts can observe filled values. Android adds a hardware-backed biometric key wrapping API requiring strong biometrics per use, with no vault integration or verified device execution. Passkey provider, automatic payment interception and production deployment remain open.

Explicit encrypted SQLite snapshot exchange now uses stock age and an independently supplied signed checkpoint, without replacing current data. Seven noncredential formats have read-only authentication and preservation adapters; semantic conversion is pending. See [remaining acceptance gates](GUARDIAN_RELEASE_GATES.md).
