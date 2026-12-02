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
