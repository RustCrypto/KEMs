use core::fmt;

/// Errors returned by `FrodoKEM` operations.
#[derive(Clone, Copy, Debug)]
pub enum Error {
    /// The secret key length is invalid.
    InvalidSecretKeyLength(usize),

    /// The public key length is invalid.
    InvalidPublicKeyLength(usize),

    /// The ciphertext length is invalid.
    InvalidCiphertextLength(usize),

    /// The shared secret length is invalid.
    InvalidSharedSecretLength(usize),

    /// The message length is invalid.
    InvalidMessageLength(usize),

    /// The salt length is invalid.
    InvalidSaltLength(usize),

    /// A key or ciphertext belongs to a different algorithm.
    AlgorithmMismatch,

    /// The algorithm name or identifier is unsupported.
    UnsupportedAlgorithm,
}

impl core::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKeyLength(n) => write!(f, "Invalid secret key length: {n}"),
            Self::InvalidPublicKeyLength(n) => write!(f, "Invalid public key length: {n}"),
            Self::InvalidCiphertextLength(n) => write!(f, "Invalid ciphertext length: {n}"),
            Self::InvalidSharedSecretLength(n) => write!(f, "Invalid shared secret length: {n}"),
            Self::InvalidMessageLength(n) => write!(f, "Invalid message length: {n}"),
            Self::InvalidSaltLength(n) => write!(f, "Invalid salt length: {n}"),
            Self::AlgorithmMismatch => f.write_str("Algorithm mismatch"),
            Self::UnsupportedAlgorithm => f.write_str("Unsupported algorithm"),
        }
    }
}

/// The result type for `FrodoKEM`
pub type FrodoResult<T> = Result<T, Error>;
