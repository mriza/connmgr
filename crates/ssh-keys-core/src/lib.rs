//! Pure-Rust SSH key inspection, generation, and strict OS ACL management.

mod perms;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use secrecy::SecretBox;
pub use secrecy::{ExposeSecret, SecretString};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, Mpint, PrivateKey, PublicKey};

const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;
const OPENSSH_PRIVATE_KEY_HEADER: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";

/// Supported SSH key algorithms for pure-Rust key generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum KeyAlgorithm {
    #[default]
    Ed25519,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
}

/// OS permission safety state of a discovered private key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPermissionStatus {
    Secure,
    TooPermissive(u32),
    Unknown,
}

/// Metadata for a discovered SSH key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredKey {
    pub name: String,
    pub private_path: PathBuf,
    pub public_path: Option<PathBuf>,
    pub algorithm: String,
    pub bits: usize,
    pub fingerprint_sha256: String,
    pub comment: String,
    pub is_encrypted: bool,
    pub permission_status: KeyPermissionStatus,
    pub linked_hosts: Vec<String>,
}

/// Parameters for generating a new SSH key pair in `ssh_dir`.
#[derive(Debug, Clone)]
pub struct GenerateKeyRequest {
    pub ssh_dir: PathBuf,
    pub filename: String,
    pub algorithm: KeyAlgorithm,
    pub comment: String,
    pub passphrase: Option<SecretString>,
    pub overwrite: bool,
}

/// Errors produced by [`SshKeyManager`] operations.
#[derive(Debug)]
pub enum KeyError {
    /// Failed to resolve the current user's home directory.
    HomeDirUnavailable,
    /// Provided key filename is empty or attempts path traversal outside `ssh_dir`.
    InvalidFilename(String),
    /// Target private key or `.pub` file already exists and `overwrite` was `false`.
    AlreadyExists(PathBuf),
    /// Expected key file was not found.
    NotFound(PathBuf),
    /// Filesystem I/O failure.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// OpenSSH key parsing, generation, or encryption failure.
    SshKey(ssh_key::Error),
    /// Failed to enforce strict owner-only OS permissions/ACLs.
    Security(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HomeDirUnavailable => write!(f, "unable to determine user home directory"),
            Self::InvalidFilename(name) => write!(f, "invalid SSH key filename '{name}'"),
            Self::AlreadyExists(path) => {
                write!(f, "SSH key file already exists at '{}'", path.display())
            }
            Self::NotFound(path) => write!(f, "SSH key file not found at '{}'", path.display()),
            Self::Io { path, source } => {
                write!(f, "I/O error on '{}': {source}", path.display())
            }
            Self::SshKey(err) => write!(f, "SSH key error: {err}"),
            Self::Security(msg) => write!(f, "security permission error: {msg}"),
        }
    }
}

impl std::error::Error for KeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::SshKey(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ssh_key::Error> for KeyError {
    fn from(err: ssh_key::Error) -> Self {
        Self::SshKey(err)
    }
}

/// Pure-Rust SSH key manager for discovery, generation, permission repair, and deletion.
pub struct SshKeyManager;

impl SshKeyManager {
    /// Returns the default `~/.ssh` directory for the current user.
    pub fn default_ssh_dir() -> Result<PathBuf, KeyError> {
        let base = directories::BaseDirs::new().ok_or(KeyError::HomeDirUnavailable)?;
        Ok(base.home_dir().join(".ssh"))
    }

    /// Scans `ssh_dir` (and any valid external private keys in `referenced_by`) for OpenSSH keys.
    ///
    /// Non-key files such as `known_hosts`, `authorized_keys`, `config`, `.pub`, `.connmgr-backups`,
    /// and arbitrary binary files are ignored gracefully without failing discovery.
    pub fn discover(
        ssh_dir: &Path,
        referenced_by: &[(String, PathBuf)],
    ) -> Result<Vec<DiscoveredKey>, KeyError> {
        let mut keys_by_canonical: BTreeMap<PathBuf, DiscoveredKey> = BTreeMap::new();

        match fs::read_dir(ssh_dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let path = entry.path();
                    if is_ignored_non_key_path(&path) {
                        continue;
                    }
                    if let Some(key) = try_inspect_private_key(&path) {
                        let dedup_key = canonical_or_normalized(&path);
                        keys_by_canonical.entry(dedup_key).or_insert(key);
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(KeyError::Io {
                    path: ssh_dir.to_path_buf(),
                    source,
                });
            }
        }

        let home_dir = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf());
        for (host_alias, raw_ref_path) in referenced_by {
            let candidates =
                expand_reference_candidates(raw_ref_path, ssh_dir, home_dir.as_deref());
            let mut matched_key = None;

            for candidate in &candidates {
                let dedup_key = canonical_or_normalized(candidate);
                if keys_by_canonical.contains_key(&dedup_key) {
                    matched_key = Some(dedup_key);
                    break;
                }
            }

            if matched_key.is_none() {
                for candidate in &candidates {
                    if !is_ignored_non_key_path(candidate)
                        && let Some(key) = try_inspect_private_key(candidate)
                    {
                        let dedup_key = canonical_or_normalized(candidate);
                        keys_by_canonical.entry(dedup_key.clone()).or_insert(key);
                        matched_key = Some(dedup_key);
                        break;
                    }
                }
            }

            if let Some(dedup_key) = matched_key
                && let Some(key) = keys_by_canonical.get_mut(&dedup_key)
                && !key.linked_hosts.iter().any(|h| h == host_alias)
            {
                key.linked_hosts.push(host_alias.clone());
            }
        }

        let mut keys: Vec<DiscoveredKey> = keys_by_canonical.into_values().collect();
        keys.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.private_path.cmp(&b.private_path))
        });
        Ok(keys)
    }

    /// Generates a new OpenSSH key pair inside `req.ssh_dir` with strict OS permissions.
    pub fn generate(req: &GenerateKeyRequest) -> Result<DiscoveredKey, KeyError> {
        validate_key_filename(&req.filename)?;

        let private_path = req.ssh_dir.join(&req.filename);
        let public_path = public_key_path_for(&private_path);

        if !req.overwrite {
            if fs::symlink_metadata(&private_path).is_ok() {
                return Err(KeyError::AlreadyExists(private_path));
            }
            if fs::symlink_metadata(&public_path).is_ok() {
                return Err(KeyError::AlreadyExists(public_path));
            }
        }

        perms::ensure_ssh_dir(&req.ssh_dir)?;

        let ssh_alg = match req.algorithm {
            KeyAlgorithm::Ed25519 => Algorithm::Ed25519,
            KeyAlgorithm::Rsa4096 => Algorithm::Rsa { hash: None },
            KeyAlgorithm::EcdsaP256 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            KeyAlgorithm::EcdsaP384 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        };

        let mut rng = ssh_key::rand_core::OsRng;
        let mut private_key = PrivateKey::random(&mut rng, ssh_alg)?;
        private_key.set_comment(&req.comment);

        let (alg_label, bits) = key_algorithm_and_bits(private_key.public_key().key_data());
        let fingerprint_sha256 = private_key.fingerprint(HashAlg::Sha256).to_string();
        let mut public_line = private_key.public_key().to_openssh()?;
        public_line.push('\n');

        let is_encrypted = match &req.passphrase {
            Some(passphrase) if !passphrase.expose_secret().is_empty() => {
                private_key =
                    private_key.encrypt(&mut rng, passphrase.expose_secret().as_bytes())?;
                true
            }
            _ => false,
        };

        let private_pem = private_key.to_openssh(LineEnding::LF)?;
        let previous_private = if req.overwrite {
            match fs::symlink_metadata(&private_path) {
                Ok(meta) if meta.is_file() => Some(SecretBox::new(Box::new(
                    fs::read(&private_path).map_err(|source| KeyError::Io {
                        path: private_path.clone(),
                        source,
                    })?,
                ))),
                Ok(_) => None,
                Err(err) if err.kind() == ErrorKind::NotFound => None,
                Err(source) => {
                    return Err(KeyError::Io {
                        path: private_path.clone(),
                        source,
                    });
                }
            }
        } else {
            None
        };

        perms::write_private_key_atomically(&private_path, private_pem.as_bytes(), req.overwrite)?;
        if let Err(err) =
            perms::write_public_key_atomically(&public_path, public_line.as_bytes(), req.overwrite)
        {
            if let Some(prev_bytes) = previous_private {
                let _ = perms::write_private_key_atomically(
                    &private_path,
                    prev_bytes.expose_secret(),
                    true,
                );
            } else {
                let _ = fs::remove_file(&private_path);
            }
            return Err(err);
        }

        Ok(DiscoveredKey {
            name: req.filename.clone(),
            permission_status: perms::check_private_key_permissions(&private_path),
            private_path,
            public_path: Some(public_path),
            algorithm: alg_label,
            bits,
            fingerprint_sha256,
            comment: req.comment.clone(),
            is_encrypted,
            linked_hosts: Vec::new(),
        })
    }

    /// Repairs overly permissive permissions on `private_key_path` (`0600` Unix / owner-only DACL Windows).
    pub fn fix_permissions(private_key_path: &Path) -> Result<(), KeyError> {
        perms::enforce_private_key_permissions(private_key_path)
    }

    /// Reads the OpenSSH public key line for `private_key_path` (from `.pub` or derived from private key).
    pub fn read_public_key(private_key_path: &Path) -> Result<String, KeyError> {
        let pub_path = public_key_path_for(private_key_path);
        match fs::read_to_string(&pub_path) {
            Ok(text) => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return Ok(trimmed.to_owned());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(KeyError::Io {
                    path: pub_path,
                    source,
                });
            }
        }

        match fs::symlink_metadata(private_key_path) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(KeyError::NotFound(private_key_path.to_path_buf()));
            }
            Err(source) => {
                return Err(KeyError::Io {
                    path: private_key_path.to_path_buf(),
                    source,
                });
            }
        }

        let private_key = PrivateKey::read_openssh_file(private_key_path)?;
        Ok(private_key.public_key().to_openssh()?)
    }

    /// Deletes both `private_key_path` and its companion `.pub` file (if present).
    pub fn delete_key_pair(private_key_path: &Path) -> Result<(), KeyError> {
        match fs::symlink_metadata(private_key_path) {
            Ok(meta) if meta.is_dir() => {
                return Err(KeyError::Io {
                    path: private_key_path.to_path_buf(),
                    source: std::io::Error::new(
                        ErrorKind::InvalidInput,
                        "cannot delete a directory as a private key",
                    ),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(KeyError::NotFound(private_key_path.to_path_buf()));
            }
            Err(source) => {
                return Err(KeyError::Io {
                    path: private_key_path.to_path_buf(),
                    source,
                });
            }
        }

        fs::remove_file(private_key_path).map_err(|source| KeyError::Io {
            path: private_key_path.to_path_buf(),
            source,
        })?;

        let pub_path = public_key_path_for(private_key_path);
        match fs::remove_file(&pub_path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(KeyError::Io {
                    path: pub_path,
                    source,
                });
            }
        }

        Ok(())
    }
}

fn validate_key_filename(filename: &str) -> Result<(), KeyError> {
    if filename.trim().is_empty()
        || filename != filename.trim()
        || filename == "."
        || filename == ".."
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
    {
        return Err(KeyError::InvalidFilename(filename.to_owned()));
    }

    let lower = filename.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "config"
            | "known_hosts"
            | "known_hosts.old"
            | "authorized_keys"
            | "authorized_keys2"
            | "environment"
            | "rc"
            | ".ds_store"
            | "thumbs.db"
            | ".connmgr-backups"
    ) || lower.ends_with(".pub")
        || lower.ends_with(".bak")
        || lower.contains(".connmgr.tmp.")
    {
        return Err(KeyError::InvalidFilename(filename.to_owned()));
    }

    #[cfg(windows)]
    if filename.contains(':') {
        return Err(KeyError::InvalidFilename(filename.to_owned()));
    }

    let mut components = Path::new(filename).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(KeyError::InvalidFilename(filename.to_owned())),
    }
}

fn public_key_path_for(private_path: &Path) -> PathBuf {
    let mut os = private_path.as_os_str().to_os_string();
    os.push(".pub");
    PathBuf::from(os)
}

fn is_ignored_non_key_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };

    if matches!(
        name,
        "config"
            | "known_hosts"
            | "known_hosts.old"
            | "authorized_keys"
            | "authorized_keys2"
            | "environment"
            | "rc"
            | ".DS_Store"
            | "Thumbs.db"
            | ".connmgr-backups"
    ) {
        return true;
    }

    if name.ends_with(".pub")
        || name.ends_with(".bak")
        || (name.starts_with('.') && name.contains(".connmgr.tmp."))
    {
        return true;
    }

    false
}

fn try_inspect_private_key(path: &Path) -> Option<DiscoveredKey> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE_BYTES || meta.len() < 32 {
        return None;
    }

    let mut file = File::open(path).ok()?;
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    let secret_bytes = SecretBox::new(Box::new(raw));

    if secret_bytes.expose_secret().len() as u64 > MAX_KEY_FILE_BYTES {
        return None;
    }

    if !contains_subslice(secret_bytes.expose_secret(), OPENSSH_PRIVATE_KEY_HEADER) {
        return None;
    }

    let private_key = PrivateKey::from_openssh(secret_bytes.expose_secret()).ok()?;
    let pub_candidate = public_key_path_for(path);
    let public_path = if pub_candidate.is_file() {
        Some(pub_candidate)
    } else {
        None
    };

    let comment = if !private_key.comment().is_empty() {
        private_key.comment().to_owned()
    } else if let Some(ref pub_path) = public_path {
        PublicKey::read_openssh_file(pub_path)
            .map(|p| p.comment().to_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let (algorithm, bits) = key_algorithm_and_bits(private_key.public_key().key_data());
    let fingerprint_sha256 = private_key.fingerprint(HashAlg::Sha256).to_string();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    Some(DiscoveredKey {
        name,
        private_path: path.to_path_buf(),
        public_path,
        algorithm,
        bits,
        fingerprint_sha256,
        comment,
        is_encrypted: private_key.is_encrypted(),
        permission_status: perms::check_private_key_permissions(path),
        linked_hosts: Vec::new(),
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn key_algorithm_and_bits(key_data: &KeyData) -> (String, usize) {
    match key_data {
        KeyData::Ed25519(_) => ("Ed25519".to_owned(), 256),
        KeyData::Rsa(rsa) => ("RSA".to_owned(), mpint_bit_len(&rsa.n)),
        KeyData::Ecdsa(ecdsa) => {
            let bits = match ecdsa {
                EcdsaPublicKey::NistP256(_) => 256,
                EcdsaPublicKey::NistP384(_) => 384,
                EcdsaPublicKey::NistP521(_) => 521,
            };
            ("ECDSA".to_owned(), bits)
        }
        KeyData::Dsa(dsa) => ("DSA".to_owned(), mpint_bit_len(&dsa.p)),
        KeyData::SkEd25519(_) => ("Ed25519-SK".to_owned(), 256),
        KeyData::SkEcdsaSha2NistP256(_) => ("ECDSA-SK".to_owned(), 256),
        KeyData::Other(other) => (other.algorithm().as_str().to_owned(), 0),
        _ => (key_data.algorithm().as_str().to_owned(), 0),
    }
}

fn mpint_bit_len(mpint: &Mpint) -> usize {
    let bytes = mpint
        .as_positive_bytes()
        .unwrap_or_else(|| mpint.as_bytes());
    let mut trimmed = bytes;
    while let Some((&0, rest)) = trimmed.split_first() {
        trimmed = rest;
    }
    match trimmed.split_first() {
        Some((&first, rest)) => rest.len() * 8 + (8 - first.leading_zeros() as usize),
        None => 0,
    }
}

fn expand_reference_candidates(
    raw_path: &Path,
    ssh_dir: &Path,
    home_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let expanded = if let Some(s) = raw_path.to_str() {
        if s == "~" {
            home_dir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| raw_path.to_path_buf())
        } else if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
            home_dir
                .map(|h| h.join(rest))
                .unwrap_or_else(|| raw_path.to_path_buf())
        } else {
            raw_path.to_path_buf()
        }
    } else {
        raw_path.to_path_buf()
    };

    let resolved = if expanded.is_relative() {
        ssh_dir.join(&expanded)
    } else {
        expanded
    };

    let mut out = vec![resolved.clone()];
    if let Some(s) = resolved.to_str()
        && let Some(stripped) = s.strip_suffix(".pub")
    {
        out.push(PathBuf::from(stripped));
    }
    out
}

fn canonical_or_normalized(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
