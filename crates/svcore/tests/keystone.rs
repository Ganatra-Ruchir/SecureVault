use svcore::keystone::{Error, kdf::{Profile, derive_wrapping_key}, keys::{Collection, collection_key, new_vault_key, wrap_vault_key, unwrap_vault_key}, record::{Context, seal, open, MAX_RECORD}};

fn context() -> Context {
    Context { vault_id:[1;16], record_id:[2;16], collection:Collection::Logins, kind:1, schema:1, revision:1 }
}

#[test]
fn record_tampering_and_context_binding() {
    let key = new_vault_key().unwrap();
    let context = context();
    let plain = b"synthetic secret";
    let blob = seal(&key, &context, plain).unwrap();
    assert_eq!(&open(&key, &context, &blob).unwrap()[..], plain);
    assert_ne!(blob, seal(&key, &context, plain).unwrap());
    let mut changed = context;
    changed.record_id[0] ^= 1;
    assert_eq!(open(&key, &changed, &blob).err(), Some(Error::Authentication));
    changed = context;
    changed.vault_id[0] ^= 1;
    assert!(open(&key, &changed, &blob).is_err());
    changed = context;
    changed.revision += 1;
    assert!(open(&key, &changed, &blob).is_err());
    changed = context;
    changed.collection = Collection::Cases;
    assert!(open(&key, &changed, &blob).is_err());
    changed = context;
    changed.kind += 1;
    assert!(open(&key, &changed, &blob).is_err());
    changed = context;
    changed.schema += 1;
    assert!(open(&key, &changed, &blob).is_err());
    let mut tampered = blob.clone();
    tampered[25] ^= 1;
    assert!(open(&key, &context, &tampered).is_err());
    assert!(open(&[0;32], &context, &blob).is_err());
    assert!(open(&key, &context, &blob[..20]).is_err());
    assert!(seal(&key, &context, &vec![0;MAX_RECORD+1]).is_err());
}

#[test]
fn separate_key_domains_and_wrapping() {
    let key = new_vault_key().unwrap();
    let id = [3;16];
    let salt = [4;16];
    let wrap = [5;32];
    let a = collection_key(&key, &id, Collection::Logins).unwrap();
    let b = collection_key(&key, &id, Collection::Documents).unwrap();
    assert_ne!(&a[..], &b[..]);
    assert_ne!(&a[..], &collection_key(&key, &[6;16], Collection::Logins).unwrap()[..]);
    let sealed = wrap_vault_key(&wrap, &key, &id, &salt, Profile::DesktopV1).unwrap();
    let recovered = unwrap_vault_key(&wrap, &sealed, &id, &salt, Profile::DesktopV1).unwrap();
    assert_eq!(&key[..], &recovered[..]);
    assert!(unwrap_vault_key(&wrap, &sealed, &id, &salt, Profile::MobileV1).is_err());
    assert!(unwrap_vault_key(&wrap, &sealed, &id, &[0;16], Profile::DesktopV1).is_err());
    assert!(unwrap_vault_key(&[0;32], &sealed, &id, &salt, Profile::DesktopV1).is_err());
}

#[test]
fn fixed_argon2_profiles() {
    assert_eq!(Profile::DesktopV1.memory_kib(), 262144);
    assert_eq!(Profile::MobileV1.memory_kib(), 65536);
    let p = b"synthetic passphrase for tests";
    let a = derive_wrapping_key(p, &[1;16], Profile::MobileV1).unwrap();
    let b = derive_wrapping_key(p, &[1;16], Profile::MobileV1).unwrap();
    let c = derive_wrapping_key(p, &[2;16], Profile::MobileV1).unwrap();
    assert_eq!(&a[..], &b[..]);
    assert_ne!(&a[..], &c[..]);
    assert!(derive_wrapping_key(b"short", &[1;16], Profile::DesktopV1).is_err());
}
