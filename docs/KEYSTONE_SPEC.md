# Keystone v1 — draft cryptographic design, not a released format

Status: implementation prototype awaiting external cryptographic review. Existing Python vaults remain unchanged. Do not use with real secrets.

## Key hierarchy
- A CSPRNG generates a 256-bit vault key; it is never derived directly from the passphrase.
- A fresh random 128-bit salt and fixed versioned Argon2id profile derive a 256-bit wrapping key. Desktop: 256 MiB; mobile: 64 MiB; both t=3, p=4. Profiles are not calibrated yet. Unknown profiles must be rejected, not downgraded.
- XChaCha20-Poly1305 wraps the vault key with a random 192-bit nonce; associated data binds protocol label, vault ID, KDF salt and profile.
- HKDF-SHA256 uses the vault ID as salt and a versioned collection label to derive distinct login, document, case and family keys.
- Record AEAD binds vault ID, record ID, collection, kind, schema and revision with a fixed-width canonical encoding. Ciphertext is nonce || AEAD output. Maximum record payload 1 MiB; streamed documents are a separate future protocol.

## Security limits
- Zeroizing Rust buffers reduce secret lifetime but do not establish erasure from all compiler copies, dependencies, process dumps or OS swap.
- AEAD provides integrity but does not detect deletion, replay of an old complete record or rollback of an entire database. A trusted external monotonic witness is still required.
- Record metadata is not confidential in this prototype. No on-disk format or import pipeline is finalized. Hardware key storage, backup/recovery, lock lifecycle and synchronization are not implemented.
- Threats include offline theft, malicious inputs, power loss, compromised unlocked endpoints, coercion, lost devices and recovery abuse. The last three require product and operational controls, not just encryption.

## Review gates
- External reviewer approves format, key separation, nonce generation, memory handling, KDF profiles and resource limits before persistence.
- Test official known-answer vectors, malformed inputs, context substitutions, crash injection, replay, migration and interoperability.
- Freeze legacy writes only after migration UX and preservation of all ten formats are verified; never overwrite originals.
- Commit Cargo.lock, audit dependency graph, establish reproducible signed builds, and test real Windows/Android hardware before release.

## SQLite persistence prototype

The caller supplies an explicitly opened SQLite connection. A strict table stores context metadata and ciphertext, with FULL synchronous mode. Insertions are no-clobber; updates authenticate the previous record and compare-and-swap its revision in an immediate transaction. Reads require exact expected context. No final on-disk format, WAL policy, database identity authentication, rollback witness, schema migration, hardware key wrapper or streaming file support is implemented. A whole-database replacement can still replay valid ciphertext. This module is not wired into the legacy app.
