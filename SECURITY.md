# Security boundaries

SecureVault is a local experimental credential storage library. Do not use
production credentials until independent security review and release checks
are complete. Report issues without including credentials, vault files, or
master passwords.

## Design evidence

- [Fernet documentation](https://cryptography.io/en/latest/fernet/):
  authenticated encryption, exact primitive description, and password-derived
  key handling. Reuse vetted library primitives rather than custom crypto.
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html):
  unique salts and expensive password-based key derivation; 600,000 PBKDF2
  SHA-256 iterations are a compatibility-oriented floor, not proof of safety.
- [Python tempfile documentation](https://docs.python.org/3/library/tempfile.html):
  securely create temporary files in the destination directory.
- [Python os documentation](https://docs.python.org/3/library/os.html#os.replace):
  atomic replacement on supported filesystems.

Threat model: offline theft or accidental corruption of encrypted files,
wrong passwords, and interrupted application writes. Not covered: malware,
keyloggers, live process inspection, hostile local directory permissions,
writers that bypass the advisory lock (including older clients and path aliases), filesystem rollback, physical memory access, or
guaranteed erasure. Fernet exposes token creation time. Use OS-level device
security and a trusted private directory. No claim of certification.

Backup verification checks authentication and record structure. New-copy
restoration does not overwrite the active vault. It does not detect rollback,
and identical ciphertext copies retain the same password and salt.
