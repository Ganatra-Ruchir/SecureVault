# SecureVault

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
- One writer only. The stale-file check detects sequential conflicting edits,
  not simultaneous races. Directory metadata durability after power loss and
  secure memory erasure are not guaranteed. POSIX temporary files are private;
  Windows access control depends on the destination directory.

## Current limitations

No cloud sync, recovery service, audited desktop interface, process lock,
automatic locking or secure clipboard integration. A compromised device or
Python process can read secrets while unlocked. Lost master passwords cannot
be recovered here. The legacy password generator's 30-word list is too small
for a secure default four-word master passphrase; do not use it for that
purpose. Its composition-based strength score is not a guessability estimate.

See [SECURITY.md](SECURITY.md) for threat model and references.

## License

MIT; see LICENSE.
