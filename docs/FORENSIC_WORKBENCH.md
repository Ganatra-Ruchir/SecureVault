# SecureVault X — research workbench

Separate from the credential vault; no access to vault storage, password
memory, session tokens or operating-system credential stores. This is an
experimental offline defensive analysis application.

## Implemented
- Explicit regular-file selection, bounded read (8 MiB), SHA-256, recognized
  header signatures, suffix discrepancy and 64 KiB block entropy.
- Strict event JSON import (512 KiB, 2,000 rows), normalized UTC timeline,
  source labels, actor/asset relationship graph, and one deterministic
  repeated-failure-followed-by-success review rule.
- Native interactive tabs, synthetic case, and clear-case action. Graph
  displays up to eight actors and eight assets; full event rows remain
  available. Findings refer to event identifiers.
- No raw content export, embedded-object extraction, executable launch,
  packet capture, background collection, network calls or stored case data.

## Usage
Run python forensic_desktop.py, or the installed securevault-forensics
command. Use synthetic demonstration first. File analysis is read-only,
not a forensic acquisition process. The SHA-256 refers to bytes read,
not a trusted signature or proof of ownership. Do not use as a substitute
for write-blocked evidence acquisition, malware detection or expert review.

Event import accepts a JSON array of exactly six fields per row:
id, timestamp (ISO-8601 with offset), kind, actor, asset, source.
Labels are pseudonymous ASCII identifiers of 1–64 characters (letters,
digits, dot, underscore, hyphen). No free-form logs, email addresses, secret
values or real credential fields. The supported kinds are login_success,
login_failure, file_changed, permission_changed, device_registered, alert,
observation. Sources are user-provided claims, not authenticated facts.
Same labels do not establish identity. No findings is not proof of safety.

Example:
[
  {"id":"e1","timestamp":"2026-01-01T09:00:00Z","kind":"observation",
   "actor":"actor-1","asset":"asset-1","source":"synthetic"}
]

## Roadmap (not implemented)
Encrypted case archive separate from the vault, structured provenance and
correction history, richer review rules with labeled benchmark fixtures,
sanitized packet/log import, local statistical analysis, evidence navigation,
defensive recovery simulation, and reproducible report exports.
No covert credential collection, surveillance, exploit automation or
authentication bypass. Independent security review remains required.

## Evidence navigation

Click an actor or asset to inspect its event subset. The timeline displays
source and event IDs, and the review selector shows only the observations
supporting each rule match. Equal timestamps do not establish order and are
excluded from the preceding-failure threshold. No causal claim is made.
