# Guardian development preview

This is not a production password manager. Use synthetic accounts and files only. Existing SecureVault data stays separate. Do not rely on experimental scam results to determine safety.

## Native vault
Install trusted Rust stable and build from repository root:
```sh
cargo test --workspace --all-targets --release
cargo build --release -p svcore --bin guardian
guardian --help
```
Run the resulting binary from target/release (guardian.exe on Windows). Use create with an absent path in a private folder. List, add, edit, remove, reveal, health and verify are explicit commands. Never pass secrets in arguments.

## Legacy migration
`python guardian_migrate.py SOURCE DESTINATION --native-binary TRUSTED_BINARY --legacy-salt LEGACY_SALT` copies credential records to a separate vault; it does not migrate documents/cases/other formats. Verify the new vault before any reliance. The original is never overwritten. Full cross-platform terminal migration still needs end-to-end testing.

## Desktop
Install Tauri prerequisites (https://v2.tauri.app/start/prerequisites/). Build with `cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml` and launch with `cargo run --manifest-path apps/desktop/src-tauri/Cargo.toml`. The app uses a separate database under its application data folder. Do not move real credentials into this preview. Bundling is disabled.

## Android and browser
Android project: apps/android; JDK 17, Gradle 8.9, Android SDK 35. Build `gradle -p apps/android :app:assembleDebug`. This development app accepts shared text only. It has no vault or automatic scam interception. Browser: load apps/extension unpacked in a test profile. It compares exact origins on demand, not autofill.

## Documents and intelligence
Use `python guardian_documents.py --help` with a separately obtained stock age binary and trusted checksum. Every ordinary age recipient can decrypt; threshold recovery is not provided. Use a trusted encrypted disk for plaintext restore staging. `python guardian_posture.py` runs optional Windows observations without changes. ML baseline: install ml/requirements.txt in an isolated environment, run `python -m ml.train_baseline --help` and use only licensed, de-identified, authorized data. No model has been trained on a modern Indian corpus here.

## Assurance
See GUARDIAN_AUDIT.md and KEYSTONE_SPEC.md. Build success is not an external audit. Open gates include threshold recovery, cross-device sync, secure autofill, hardware-backed unlock, full migration, actual model validation, accessibility, signing and real-device/pilot verification.

## Additional previews
Optional dependencies: requirements-guardian-preview.txt. guardian_recovery offers separate threshold backup, guardian_mask raster masking, guardian_apk limited static inspection, guardian_transfer signed manual snapshot exchange, guardian_legacy read-only authentication and encrypted preservation of legacy formats. ml/train_transformer.py requires authorized data and trusted local checkpoint. See [release gates](GUARDIAN_RELEASE_GATES.md).
