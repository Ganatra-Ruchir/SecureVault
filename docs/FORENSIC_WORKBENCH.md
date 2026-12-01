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
  packet capture, background collection or network calls.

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

## Remaining roadmap
Raw packet parsing, broader log formats, correction history, independent
benchmark datasets, ML models, and an independent security review are not
implemented. The deterministic analyst is not an AI model.
No covert credential collection, surveillance, exploit automation or
authentication bypass. Independent security review remains required.

## Evidence navigation

Click an actor or asset to inspect its event subset. The timeline displays
source and event IDs, and the review selector shows only the observations
supporting each rule match. Equal timestamps do not establish order and are
excluded from the preceding-failure threshold. No causal claim is made.

## Case components

Volume import is a JSON array (512 KiB / 2,000 rows) with exactly id,
timestamp, device, protocol (tcp/udp/icmp/other), bytes (nonnegative integer
up to 10^12), source. All IDs must be pseudonyms, not actual endpoints or
identifiers. No capture, payload or destination fields. Compare each volume
with up to 50 strictly preceding same-device/protocol samples; at least ten
and nonzero median absolute deviation required. Modified z magnitude >6 is
a review hint only. No training or malware verdict.

Recovery JSON: { "roots":["device","offline-backup"], "accounts":[
{"id":"account-a","methods":[["device"],["offline-backup"]]} ] }.
Each method is an AND of declared prerequisites; methods are OR alternatives.
Choose unavailable roots to assess recovery availability. Cycles without a
seed remain unresolved. No real account access, ranking of targets or
attack-path inference.

Case snapshots use separate SVXCASE1 format, random salt, PBKDF2-SHA256
600,000 and authenticated Fernet ciphertext. Explicit independent passphrase,
no overwrites, no automatic save. Restore validates the complete schema
before replacing in-memory state. Save a new file for each revision. Only
events, flow summaries and recovery model are archived; binary metadata is
transient. Aggregate JSON export excludes labels, sources and event IDs;
its checksum detects accidental changes only, not malicious re-signing.
Neither archive authentication nor the deterministic analyst proves imported
claims. Use a private directory and synthetic data pending independent review.

The workspace uses a compact high-contrast header, selected tab state,
observation-count edge labels and textual recovery statuses. Clear, demo and
successful archive restore ask before discarding current in-memory evidence.
The application does not guarantee secure memory erasure on clear. GUI
regressions capture synthetic screenshots at normal and compact sizes.

## Bounded structural extensions

PNG chunk length/CRC and end marker, GIF dimensions, SQLite file-header
page size/version, RIFF WAVE header and chunk bounds, PDF version, ZIP end
record candidate, and GZIP header indicators. These are metadata-only
checks, not parsers or authenticity/validity verdicts. No database queries,
archive decompression, embedded strings, file execution or raw payload
extraction. Raw input remains subject to the existing 8 MiB limit.

ML research tab compares externally sourced aggregate-series research
metrics. See MODEL_RESEARCH.md; not an operational security model.

## Research-hardening iteration

Timeline text filtering composes with evidence selection and displays a
visible result count. The graph node selector reaches all nodes by keyboard,
not just the canvas slice. Event replacement asks for confirmation.
Authentication review counts are separated by declared source labels.
BMP/TIFF/WEBP metadata checks remain bounded and never decode pixels.
Performance checks use synthetic inputs at current supported limits
(8 MiB file, 2,000 events, 2,000 flow summaries) and report time and Python
allocation peak, not production scalability. See CPU_RESEARCH.md for the
separate trained-model research; operational scores are not enabled.

The binary inspector now computes block and global entropy using a single
histogram pass. The capacity check separates uninstrumented elapsed time
from traced allocation measurement; timing with tracing is not UI latency.
