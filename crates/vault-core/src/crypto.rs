//! Binary format (`CMVAULT1`), Argon2id key derivation, and XChaCha20-Poly1305 AEAD.

use std::hint::black_box;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::VaultError;

/// Magic header identifying a `connmgr` encrypted vault file.
pub const MAGIC: &[u8; 8] = b"CMVAULT1";

/// Current on-disk vault format version.
pub const CURRENT_VERSION: u16 = 1;

/// Minimum allowed Argon2id memory cost in KiB (64 MiB).
pub const MIN_M_COST_KIB: u32 = 65_536;

/// Minimum allowed Argon2id time cost (iterations).
pub const MIN_T_COST: u32 = 3;

/// Minimum allowed Argon2id parallelism lanes.
pub const MIN_P_COST: u32 = 1;

/// Upper safety bound for Argon2id memory cost in KiB (1 GiB) to prevent OOM on corrupted headers.
pub const MAX_M_COST_KIB: u32 = 1_048_576;

/// Upper safety bound for Argon2id time cost to prevent CPU DoS on corrupted headers.
pub const MAX_T_COST: u32 = 1_000;

/// Upper safety bound for Argon2id parallelism lanes.
pub const MAX_P_COST: u32 = 64;

/// Default Argon2id memory cost in KiB for newly initialized/rekeyed vaults.
pub const DEFAULT_M_COST_KIB: u32 = MIN_M_COST_KIB;

/// Default Argon2id time cost for newly initialized/rekeyed vaults.
pub const DEFAULT_T_COST: u32 = MIN_T_COST;

/// Default Argon2id parallelism for newly initialized/rekeyed vaults.
pub const DEFAULT_P_COST: u32 = MIN_P_COST;

/// Length in bytes of the Argon2id salt.
pub const SALT_LEN: usize = 32;

/// Length in bytes of the XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;

/// Length in bytes of the Poly1305 authentication tag.
pub const TAG_LEN: usize = 16;

/// Length in bytes of the derived symmetric key.
pub const KEY_LEN: usize = 32;

/// Total serialized size in bytes of the `CMVAULT1` header.
pub const HEADER_LEN: usize = 8 + 2 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

/// Parsed `CMVAULT1` header fields, bound in serialized form as AEAD AAD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u16,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    /// Creates a new header with default Argon2id parameters and fresh random salt and nonce.
    pub fn new_random() -> Self {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        Self {
            version: CURRENT_VERSION,
            m_cost: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
            salt,
            nonce,
        }
    }

    /// Returns a copy of this header with a freshly generated 24-byte random nonce.
    pub fn with_fresh_nonce(&self) -> Self {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        Self {
            version: self.version,
            m_cost: self.m_cost,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
            salt: self.salt,
            nonce,
        }
    }

    /// Serializes the header into its fixed 78-byte little-endian binary representation.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..8].copy_from_slice(MAGIC);
        buf[8..10].copy_from_slice(&self.version.to_le_bytes());
        buf[10..14].copy_from_slice(&self.m_cost.to_le_bytes());
        buf[14..18].copy_from_slice(&self.t_cost.to_le_bytes());
        buf[18..22].copy_from_slice(&self.p_cost.to_le_bytes());
        buf[22..54].copy_from_slice(&self.salt);
        buf[54..78].copy_from_slice(&self.nonce);
        buf
    }
}

/// Parses and validates a `CMVAULT1` header, returning the header and remaining ciphertext slice.
pub fn parse_header(bytes: &[u8]) -> Result<(VaultHeader, &[u8]), VaultError> {
    if bytes.len() >= MAGIC.len() && &bytes[..MAGIC.len()] != MAGIC {
        return Err(VaultError::CorruptedFormat("invalid vault magic"));
    }
    if bytes.len() < HEADER_LEN + TAG_LEN {
        return Err(VaultError::CorruptedFormat("vault file truncated"));
    }

    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != CURRENT_VERSION {
        return Err(VaultError::CorruptedFormat("unsupported vault version"));
    }

    let m_cost = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
    let t_cost = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
    let p_cost = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);

    validate_kdf_params(m_cost, t_cost, p_cost)?;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[22..54]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[54..78]);

    Ok((
        VaultHeader {
            version,
            m_cost,
            t_cost,
            p_cost,
            salt,
            nonce,
        },
        &bytes[HEADER_LEN..],
    ))
}

/// Validates Argon2id cost parameters against minimum security floors and upper bounds.
pub fn validate_kdf_params(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<(), VaultError> {
    if m_cost < MIN_M_COST_KIB || t_cost < MIN_T_COST || p_cost < MIN_P_COST {
        return Err(VaultError::CorruptedFormat(
            "argon2id parameters below minimum security floor",
        ));
    }
    if m_cost > MAX_M_COST_KIB || t_cost > MAX_T_COST || p_cost > MAX_P_COST {
        return Err(VaultError::CorruptedFormat(
            "argon2id parameters exceed safe bounds",
        ));
    }
    Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|_| VaultError::CorruptedFormat("invalid argon2id parameters"))?;
    Ok(())
}

/// Derives a 256-bit key using Argon2id and the parameters in `header`.
pub fn derive_key(
    password: &SecretString,
    header: &VaultHeader,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    validate_kdf_params(header.m_cost, header.t_cost, header.p_cost)?;
    let params = Params::new(header.m_cost, header.t_cost, header.p_cost, Some(KEY_LEN))
        .map_err(|_| VaultError::CorruptedFormat("invalid argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.expose_secret().as_bytes(), &header.salt, &mut *key)
        .map_err(|_| VaultError::CorruptedFormat("argon2id key derivation failed"))?;
    Ok(key)
}

/// Encrypts `plaintext` with `key` and binds the serialized `header` as AAD.
pub fn encrypt_with_key(
    key: &Zeroizing<[u8; KEY_LEN]>,
    header: &VaultHeader,
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let header_bytes = header.to_bytes();
    let cipher = XChaCha20Poly1305::new((&**key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&header.nonce),
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| VaultError::CorruptedFormat("vault encryption failed"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts `ciphertext` with `key` and verifies `header_bytes` as AEAD AAD.
pub fn decrypt_with_key(
    key: &Zeroizing<[u8; KEY_LEN]>,
    header_bytes: &[u8],
    header: &VaultHeader,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cipher = XChaCha20Poly1305::new((&**key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&header.nonce),
            Payload {
                msg: ciphertext,
                aad: header_bytes,
            },
        )
        .map_err(|_| VaultError::WrongPassword)?;
    Ok(Zeroizing::new(plaintext))
}

/// Constant-time comparison of two 32-byte keys.
pub fn constant_time_eq(a: &[u8; KEY_LEN], b: &[u8; KEY_LEN]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}
