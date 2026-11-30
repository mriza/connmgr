//! Hybrid Argon2id + XChaCha20-Poly1305 encrypted credential vault.

pub mod crypto;
pub mod session;

use std::fmt;

pub use secrecy::{ExposeSecret, SecretString};
pub use session::{KeyringBackend, OsKeyringBackend, VaultSession, VaultStore};

/// Errors returned by vault initialization, unlocking, keyring lookup, and persistence.
#[derive(Debug)]
pub enum VaultError {
    /// Header parsed cleanly, but AEAD tag verification or password check failed.
    WrongPassword,
    /// Vault file failed header magic/version/KDF floor checks, was truncated, or had corrupt JSON.
    CorruptedFormat(&'static str),
    /// Operation requires an unlocked [`VaultSession`].
    Locked,
    /// Platform keyring backend is unavailable or failed.
    KeyringUnavailable(String),
    /// Filesystem I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => write!(f, "incorrect vault master password"),
            Self::CorruptedFormat(reason) => write!(f, "corrupted vault format: {reason}"),
            Self::Locked => write!(f, "vault is locked"),
            Self::KeyringUnavailable(msg) => write!(f, "OS keyring unavailable: {msg}"),
            Self::Io(err) => write!(f, "vault I/O error: {err}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for VaultError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
