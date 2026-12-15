//! Version 1 fixed profiles. No attacker-supplied arbitrary parameters.
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;
use super::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    DesktopV1,
    MobileV1,
}

impl Profile {
    pub fn memory_kib(self) -> u32 {
        match self {
            Self::DesktopV1 => 256 * 1024,
            Self::MobileV1 => 64 * 1024,
        }
    }
}

pub fn derive_wrapping_key(
    passphrase: &[u8], salt: &[u8; 16], profile: Profile,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if passphrase.len() < 15 || passphrase.len() > 4096 {
        return Err(Error::InvalidInput);
    }
    let params = Params::new(profile.memory_kib(), 3, 4, Some(32))
        .map_err(|_| Error::Derivation)?;
    let algorithm = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    algorithm.hash_password_into(passphrase, salt, &mut out[..])
        .map_err(|_| Error::Derivation)?;
    Ok(out)
}
