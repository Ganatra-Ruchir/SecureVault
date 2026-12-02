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
| W06 | Fernet and misleading claims | Open | Context-bound audited record AEAD, correct claims on all surfaces |
| W07 | PBKDF2 default | Open | Argon2id default with explicit migration, calibrated floors and compatibility |
| W08 | Ten formats, eight secrets | Open | Reviewed key hierarchy and all legacy import fixtures |
| W09 | Emergency access | Open | Reviewed threshold recovery, stock-age interop and trustee drills |
| W10 | Hard-link publication on USB | Separate | PR #20 is open; real FAT32/exFAT/SMB failure and crash tests required |
| W11 | Whole-file memory limits | Open | Streaming authenticated blobs, bounded memory and interrupted writes |
| W12 | One entry per service | Open | UUID item schema, migrations, multi-account preservation |
| W13 | No browser/phone autofill | Open | Exact-origin consented native messaging and platform tests |
| W14 | Password health | Open | Guessability, privacy-preserving breach checks, 2FA coverage |
| W15 | Passphrase list unavailable | Open | Licensed bundled verified list and entropy tests |
| W16 | Implicit vault creation | Open | Explicit creation across CLI/UI/API, tests and migration notes |
| W17 | Secrets in Python memory | Open | Reviewed native core, memory handling and documented limitations |
| W18 | Rollback protection | Open | External monotonic witness and replay/restore tests |
| W19 | Device posture gaps | Open | Read-only OS observations and known-configuration validation |
| W20 | Irrelevant CPU research | Open | Archive research without breaking users; remove from consumer UX |
| W21 | Analyst-only forensics | Open | Consent-based incident playbooks, redacted evidence exports |
| W22 | Self-reported readiness | Open | Measured restore and trustee verification drills |
| W23 | Disconnected apps | Open | Shared lock state, lifecycle and migration tests |
| W24 | Accessibility and language | Open | Accessible localized UI, manual screen-reader and usability tests |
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
