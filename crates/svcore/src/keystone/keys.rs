//! A random vault key; distinct HKDF domains for collections.
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;
use super::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collection { Logins, Documents, Cases, Family }

impl Collection {
    pub(crate) fn code(self) -> u8 {
        match self { Self::Logins => 1, Self::Documents => 2, Self::Cases => 3, Self::Family => 4 }
    }
}

pub fn new_vault_key() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut key[..]).map_err(|_| Error::Randomness)?;
    Ok(key)
}

pub fn collection_key(
    vault_key: &[u8; 32], vault_id: &[u8; 16], collection: Collection,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let hk = Hkdf::<Sha256>::new(Some(vault_id), vault_key);
    let mut info = b"SecureVault/Guardian/v1/collection/".to_vec();
    info.push(collection.code());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut key[..]).map_err(|_| Error::Derivation)?;
    Ok(key)
}

use chacha20poly1305::{aead::{Aead, Payload}, KeyInit, XChaCha20Poly1305, XNonce};
use super::kdf::Profile;

fn wrap_aad(vault_id: &[u8; 16], salt: &[u8; 16], profile: Profile) -> Vec<u8> {
    let mut aad = b"SecureVault/Guardian/v1/wrapped-vault-key/".to_vec();
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(salt);
    aad.push(match profile { Profile::DesktopV1 => 1, Profile::MobileV1 => 2 });
    aad
}

/// Wrap the random vault key with a separately derived passphrase key.
/// The caller must persist the salt and profile; no serialization is defined yet.
pub fn wrap_vault_key(
    wrapping_key: &[u8; 32], vault_key: &[u8; 32], vault_id: &[u8; 16],
    salt: &[u8; 16], profile: Profile,
) -> Result<[u8; 72], Error> {
    let cipher = XChaCha20Poly1305::new(wrapping_key.into());
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Randomness)?;
    let sealed = cipher.encrypt(XNonce::from_slice(&nonce), Payload {
        msg: vault_key, aad: &wrap_aad(vault_id, salt, profile),
    }).map_err(|_| Error::Authentication)?;
    let mut out = [0u8; 72];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&sealed);
    Ok(out)
}

pub fn unwrap_vault_key(
    wrapping_key: &[u8; 32], sealed: &[u8; 72], vault_id: &[u8; 16],
    salt: &[u8; 16], profile: Profile,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let cipher = XChaCha20Poly1305::new(wrapping_key.into());
    let plain = Zeroizing::new(cipher.decrypt(XNonce::from_slice(&sealed[..24]), Payload {
        msg: &sealed[24..], aad: &wrap_aad(vault_id, salt, profile),
    }).map_err(|_| Error::Authentication)?);
    if plain.len() != 32 { return Err(Error::Authentication); }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    Ok(key)
}
