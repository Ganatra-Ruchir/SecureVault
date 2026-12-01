# Operational document integrity review

Use only explicitly authorized documents and backups. Select each known-good
file with a pseudonymous label, capture an approved baseline, save it encrypted,
then select later copies under the same labels. Match means byte identity,
changed means different bytes, not checked means no comparison was supplied,
and unlisted means the label was not in the baseline. Never interpret not
checked as deletion. A change may be legitimate. Baseline approval is a human
decision. Archive encryption authenticates stored records, not provenance.
Review all required documents; keep the trusted baseline separately and do
not replace it merely because a check found changes. Aggregate report omits
per-item labels and file hashes; its digest is not a signature. No recursion,
directory scanning, background monitoring, network, file modification or
credential access. Paths and original contents are not retained. Max 100
items, 64 MiB per file. Hash streaming bounds memory. Local regular files only;
hostile filesystem races, whole-baseline rollback, and independent review
remain limitations. Integrity workspace is separate from Casebook history:
global Clear/Demo refers to case observations, use the Integrity Clear button
to discard that workspace. Close warns before discarding either.

## Repeatable local CLI

Capture known-good versions with explicit approval and individually selected files:

    securevault-integrity capture approved.svxi --approved --item policy-01 approved.txt --item backup-01 approved-backup.enc

Later review explicit copies under the same labels:

    securevault-integrity review approved.svxi --item policy-01 current.txt --item backup-01 current-backup.enc --report review.json

Passphrases are prompted without echo, not accepted as arguments. Exit status
0 means complete byte match (or successful capture), 2 means a valid review
with changes, unchecked items or unlisted items, 1 means an operation error.
No existing output file is replaced. This can be used in a manually initiated
release or document checklist. It does not establish file safety, real-world
user acceptance, signed evidence, or automatic monitoring. CI executes a
100-label controlled acceptance scenario and a maximum-size file check.
