# SecureVault Nexus

Run `securevault-nexus` or `python nexus_desktop.py` to open the dashboard. You can review your device, learn about scams, check privacy settings, open your encrypted vault, practise recovery and check whether documents have changed. [Scope](docs/NEXUS.md).

An experimental local Python credential vault. No account, network service,
browser scraping, or automatic credential collection. This is not an audited
replacement for a mature password manager.

## Run locally

Use Python 3.12 or newer. Install dependencies with
`python -m pip install -r requirements.txt`. Run the synthetic test suite using
`python -m unittest discover -s tests -v`.

```python
from getpass import getpass
from vault import SecureVault

vault = SecureVault("local.enc")
if not vault.unlock(getpass("Master password: ")):
    raise SystemExit("Unable to unlock or create vault")
try:
    print(vault.list_services())  # service names only
finally:
    vault.lock()
```

New vaults require at least 15 characters; use a long independently generated
master passphrase. Never put a real master password in code or terminal
arguments. The existing add_password, get_password, list_services and
delete_password methods require an unlocked vault.

## Storage and compatibility

- New files contain a version marker, a unique random 16-byte salt and a Fernet
  token. PBKDF2-HMAC-SHA256 uses 600,000 iterations. Fernet authenticates
  ciphertext using HMAC-SHA256 and encrypts with AES-128-CBC; it is not AES-256.
- Existing ciphertext with its original 16-byte salt and 480,000 iterations
  remains readable and writable in its original format. For a legacy vault,
  keep its original salt, and supply legacy_salt_file if it is outside the
  working directory. This version does not automatically migrate legacy data.
- New vaults need only one encrypted file for backup. Legacy vaults require
  both ciphertext and salt. Store backups separately, test recovery with
  synthetic data, and never commit any vault files or credentials.
- Failed authentication clears the session; data operations then fail closed.
  Updates write encrypted bytes to a same-directory temporary file, flush them,
  and replace the destination. New files use no-clobber hard-link creation;
  unsupported filesystems fail closed. Use a private local directory.
- Cooperating writers use an OS lock on a persistent sidecar file and compare
  the encrypted snapshot before replacing it. Do not remove the lock sidecar
  while the application is running. Use a single canonical path on a private
  local filesystem; network shares, aliases and old clients are unsupported. Directory metadata durability after power loss and
  secure memory erasure are not guaranteed. POSIX temporary files are private;
  Windows access control depends on the destination directory.

## Current limitations

No cloud sync, recovery service, audited desktop interface or secure clipboard integration. A local terminal interface is available. A compromised device or
Python process can read secrets while unlocked. Lost master passwords cannot
be recovered here. The old 30-word passphrase fallback and composition score have been removed.

## Local terminal interface

Run `python vault_cli.py /path/to/private/local.enc`. The app asks for a
master password without echo. Pass `--create` to explicitly create a new vault;
otherwise existing files only are opened. Commands:
list, add, view, generate, health, rekey, lock. Existing entries require explicit
replacement confirmation; revealing passwords requires explicit confirmation.
Terminal scrollback can retain revealed text. The health summary reports
length and reuse counts only. No automatic lock yet; type lock or close the
session whenever leaving the device.

## Password generation

`PasswordGenerator().generate()` generates 24 random characters using Python
secrets and supports selected character groups and exclusions. Use at least
12 characters (24 recommended). The former strength score has changed to
a length/repetition screening result, not a guessability estimate.

Passphrase generation now requires a trusted explicit list of 7776 or more
distinct words; no weak fallback or automatic download. Obtain the original
long list from [EFF](https://www.eff.org/dice) independently, then use
`load_eff_wordlist(path)` and `generate_passphrase(words=words)` for six
independent random draws. Structural validation does not authenticate the
wordlist publisher. Six uniform draws from 7776 unique words provide about
77.5 bits of generator entropy.

See [SECURITY.md](SECURITY.md) for threat model and references.

## License

MIT; see LICENSE.

## Desktop preview (local only)

Run `python desktop.py /path/to/private/local.enc` with Tk installed. The
workspace includes search, masked credential editing, random generation,
explicit replacement confirmation and local health counts. It locks after
five minutes without keyboard or mouse button activity in the application.
Revealed fields remask after five seconds. This is application inactivity,
not an OS screen-lock detector. No clipboard integration, browser extension
or signed installer yet. Use synthetic data pending independent review.

### Install locally from source

In a dedicated Python virtual environment with Tk available, run
`python -m pip install .` from the repository. Start the installed commands
`securevault /path/to/private/local.enc` or
`securevault-desktop /path/to/private/local.enc`.
CI builds and smoke-tests a wheel and separately builds unsigned portable
Windows previews. The wheel is not published to PyPI. No vault data is packaged.

The desktop encrypted-backup action supports standalone SV2 files and
requires a new filename. It copies authenticated ciphertext without replacing
existing files. To test recovery, open the backup as a separate vault using
the same master password. Original legacy files still require manual paired
ciphertext/salt backups. Do not back up into a public or synced folder.

### Workspace refinement

Clickable All / Review / Short / Reused indicators filter the same library.
Review counts the union; short and reused can overlap. Search matches service
and category; the category selector combines with the active health filter.
Categories are encrypted with the rest of the entry; existing records without
categories remain readable. Service names are fixed during edits; use New to
create another entry. The locked screen has an opt-in, finite decorative
animation; the unlocked workspace has no ambient motion. Ctrl+F focuses
search and Ctrl+L locks. CI captures only synthetic screenshots.

### Portable Windows preview

CI builds an unsigned Windows folder bundle with PyInstaller and runs an
isolated synthetic startup, unlock, save and lock smoke test. When the job
passes, download the SecureVault-Windows-portable-unsigned artifact from the
matching Actions run, extract the entire folder and open SecureVault.exe.
The launcher asks whether to open an existing file or create a new file.
This is a portable test build, not a signed installer or a production release.
Do not bypass operating-system security warnings or use real credentials.

## SecureVault X research preview

Separate offline forensic workbench: `python forensic_desktop.py` or installed
`securevault-forensics`. Analyze explicitly selected file structure and import
pseudonymous event records. No access to the credential vault. See
[scope, schema and limitations](docs/FORENSIC_WORKBENCH.md).

SecureVault X now includes separate encrypted case snapshots, imported volume
summary analysis, declared recovery availability simulation, and an aggregate
analyst brief. See the documented limits. The forensic workbench is not an
AI model or a production incident-response product.

See [model research](docs/MODEL_RESEARCH.md) for two trained models and an
external benchmark, and [release assurance](docs/SECURITY_REVIEW.md) for
unsigned-build limitations. Research metrics are not operational security scores.

### Master password rotation (desktop and CLI)

The desktop Rekey action and CLI `rekey` command require the current master passphrase, a different new
passphrase and confirmation. Save a separate encrypted backup before rotation;
older backups remain decryptable with the previous passphrase. After successful
rotation, create a new backup. Explicit rotation of a legacy vault creates the
standalone SV2 format, leaving the old salt untouched. No real credentials
were used for regression tests. See docs/SECURITY_REVIEW.md for limits.

### Recovery assurance

The locked desktop screen can verify a standalone SV2 backup or restore an
authenticated encrypted copy to a new path. No existing file is replaced.
CLI opens existing vaults by default; use `--create` for new vaults.
Use `securevault backup.enc --verify-backup` or `securevault backup.enc --restore-to recovered.enc` (password prompted privately). The result reports
only the entry count and whether restoration completed. This checks encrypted
content and readback, not freshness or protection from filesystem rollback.
If a post-publication readback fails, inspect the destination before retrying;
the application cannot promise the new file was never created.

## SecureVault X Casebook — versioned investigations

The workbench starts with a case overview and an encrypted revision journal.
Capture normalized working snapshots, compare aggregate changes, restore a
selected checkpoint into the working copy, and save/open a separate .svxb
casebook. No automatic collection or original evidence contents are retained.
Eight revisions per book; archive size bounded. Existing .svx snapshots remain
supported. See [Casebook design](docs/CASEBOOK.md).

## Practical document integrity workspace

Open Integrity in SecureVault X to compare explicitly selected approved
documents and backups with later copies, preserve encrypted baselines and
export aggregate review reports. No background scanning or content retention.
See [operational workflow](docs/INTEGRITY.md).

## SecureVault Ready — for everyday users

Start with `securevault-ready` (or `python readiness_desktop.py`). A separate
plain-language guide for preparing for a digital emergency, losing a phone,
suspected account takeover, or computer failure. Four guided checklists,
next steps and generic printable action plans; no personal data required.
See [scope and guidance](docs/READY.md). Checkmarks are self-reported.

Ready also provides explicit local checks for a harmless backup-restore
practice file and the documented Windows inactivity-lock policy. Measured
results are separate from self-reported checkmarks; no account access or
claim of complete recovery.

Nexus is a unified entry point, not a background security agent or audited
antivirus. Privacy and household reviews are manual; scam indicators are
not a safety verdict. No account access or monitoring.

Nexus History supports explicit encrypted review snapshots and a two-file
byte comparison, with current-session observations kept separate from old
records. No passwords, raw URLs or document fingerprints are stored in history.

The Nexus Safe tab creates and verifies independent encrypted document copies
(up to 16 MiB), and recovers to a new explicitly chosen plaintext filename.
Originals are never replaced or removed. This is an experimental backup tool,
not an audited encrypted filesystem.

Emergency kit (Nexus Safe): protect up to 30 selected documents in one
portable encrypted archive (32 MiB combined), authenticate its complete
contents, recover to a fresh folder, or create a new passphrase-protected
copy. Recovery output is plaintext; no original is deleted or overwritten.

Recovery rehearsal: four tabletop emergency scenarios and six generic
self-assessment questions. Unknowns are never treated as verified readiness.
Export a blank practice plan; no personal answers are saved.

Scam review includes an offline message explanation assistant. Experimental contextual English, Hindi, Gujarati and Hinglish warning
indicators include Indian scam patterns, bare links and limited brand-domain
checks. No message storage, link fetching or safety verdict. Historical SMS spam
benchmark reports precision, recall, false-positive rate and Wilson intervals;
it is not a modern scam detection benchmark. See [Guardian audit remediation](docs/GUARDIAN_AUDIT.md).

Historical SMS benchmark: `python scam_benchmark.py --dataset-zip PATH` uses
a locally acquired original UCI archive, verifies its corpus SHA-256 and
reports only aggregates. This is an educational warning baseline, not a
trained or independently validated fraud classifier.

Sentinel foundation preview: Nexus action planning now uses a shared bounded
session evidence contract. Evidence details distinguish observed settings,
inferred warning signs, reported responses and unknowns. No persistent case
store or new cryptographic broker is included yet.

Sentinel incident cases: capture bounded evidence checkpoints and self-reported
follow-through, then explicitly save/open an authenticated encrypted copy.
Historical cases never replace live observations. CI emits runtime dependency
inventory and security reports; builds remain unsigned experimental previews.

Experimental SV3 migration (CLI): `securevault old.enc --migrate-copy new.enc`
creates a separate authenticated Argon2id-derived Fernet vault. Original and
legacy salt are preserved. SV2 remains the default creation format; SV3
requires a compatible build. Never delete the original before verifying and
backing up the new copy.
The locked desktop screen for an existing vault also provides **Create upgraded vault copy**. The source is never replaced.

## Guardian development branch

See [Guardian preview build instructions](docs/GUARDIAN_BUILD.md) for the native CLI, Tauri desktop, Android share-text, browser origin checker, migration and document tools. Experimental; not a release or audit certification.
