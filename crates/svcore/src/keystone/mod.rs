pub mod kdf;
pub mod keys;
pub mod record;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    Derivation,
    Randomness,
    Authentication,
}
