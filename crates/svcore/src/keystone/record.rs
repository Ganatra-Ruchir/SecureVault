//! Context-bound record AEAD. No disk format or migration yet.
use chacha20poly1305::{
    aead::{Aead, Payload}, KeyInit, XChaCha20Poly1305, XNonce,
};
use zeroize::Zeroizing;
use super::{Error, keys::{collection_key, Collection}};

pub const MAX_RECORD: usize = 1024 * 1024;
const NONCE_SIZE: usize = 24;
const TAG_SIZE: usize = 16;

#[derive(Clone, Copy)]
pub struct Context {
    pub vault_id: [u8; 16],
    pub record_id: [u8; 16],
    pub collection: Collection,
    pub kind: u16,
    pub schema: u16,
    pub revision: u64,
}

impl Context {
    fn aad(&self) -> Vec<u8> {
        let mut out = b"SecureVault/Guardian/v1/record/".to_vec();
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.record_id);
        out.push(self.collection.code());
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&self.schema.to_be_bytes());
        out.extend_from_slice(&self.revision.to_be_bytes());
        out
    }
    fn validate(&self) -> Result<(), Error> {
        if self.kind == 0 || self.schema == 0 || self.revision == 0 {
            Err(Error::InvalidInput)
        } else { Ok(()) }
    }
}

/// Return 24-byte random nonce followed by ciphertext and authentication tag.
pub fn seal(key: &[u8; 32], context: &Context, plain: &[u8]) -> Result<Vec<u8>, Error> {
    context.validate()?;
    if plain.len() > MAX_RECORD { return Err(Error::InvalidInput); }
    let key = collection_key(key, &context.vault_id, context.collection)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let mut nonce = [0u8; NONCE_SIZE];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Randomness)?;
    let ciphertext = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: &context.aad() })
        .map_err(|_| Error::Authentication)?;
    let mut out = nonce.to_vec();
    out.extend(ciphertext);
    Ok(out)
}

pub fn open(key: &[u8; 32], context: &Context, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    context.validate()?;
    if sealed.len() < NONCE_SIZE + TAG_SIZE || sealed.len() > MAX_RECORD + NONCE_SIZE + TAG_SIZE {
        return Err(Error::InvalidInput);
    }
    let key = collection_key(key, &context.vault_id, context.collection)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let (nonce, ciphertext) = sealed.split_at(NONCE_SIZE);
    let plain = cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad: &context.aad() })
        .map_err(|_| Error::Authentication)?;
    Ok(Zeroizing::new(plain))
}
