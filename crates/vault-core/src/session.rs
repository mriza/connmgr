//! Vault persistence, OS keyring integration, and in-memory unlocked session.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::VaultError;
use crate::crypto::{
    HEADER_LEN, KEY_LEN, VaultHeader, constant_time_eq, decrypt_with_key, derive_key,
    encrypt_with_key, parse_header,
};

const KEYRING_SERVICE: &str = "com.connmgr.vault";
const KEYRING_ACCOUNT: &str = "master-unlock";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Abstraction over OS-provided secret storage for hybrid vault auto-unlock.
pub trait KeyringBackend: Send + Sync {
    /// Retrieves the cached master unlock secret for `account`, if present.
    fn get_unlock_secret(&self, account: &str) -> Result<Option<SecretString>, VaultError>;

    /// Stores the master unlock `secret` for `account`.
    fn set_unlock_secret(&self, account: &str, secret: &SecretString) -> Result<(), VaultError>;

    /// Removes any stored unlock secret for `account`.
    fn delete_unlock_secret(&self, account: &str) -> Result<(), VaultError>;
}

/// Production [`KeyringBackend`] backed by the platform keyring (`keyring` crate).
pub struct OsKeyringBackend;

impl KeyringBackend for OsKeyringBackend {
    fn get_unlock_secret(&self, account: &str) -> Result<Option<SecretString>, VaultError> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))?;
        match entry.get_password() {
            Ok(pw) => {
                let pw = Zeroizing::new(pw);
                Ok(Some(SecretString::from(pw.as_str())))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(VaultError::KeyringUnavailable(err.to_string())),
        }
    }

    fn set_unlock_secret(&self, account: &str, secret: &SecretString) -> Result<(), VaultError> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))?;
        entry
            .set_password(secret.expose_secret())
            .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))
    }

    fn delete_unlock_secret(&self, account: &str) -> Result<(), VaultError> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(VaultError::KeyringUnavailable(err.to_string())),
        }
    }
}

/// Encrypted payload schema stored inside the XChaCha20-Poly1305 ciphertext.
#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    #[serde(default)]
    host_passwords: BTreeMap<String, String>,
    #[serde(default)]
    key_passphrases: BTreeMap<String, String>,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for (mut key, mut secret) in std::mem::take(&mut self.host_passwords) {
            key.zeroize();
            secret.zeroize();
        }
        for (mut key, mut secret) in std::mem::take(&mut self.key_passphrases) {
            key.zeroize();
            secret.zeroize();
        }
    }
}

/// Entry point for initializing, unlocking, and integrating `vault.cmv` with the keyring.
pub struct VaultStore;

impl VaultStore {
    /// Returns the default platform-specific `vault.cmv` path.
    pub fn default_path() -> Result<PathBuf, VaultError> {
        let dirs =
            directories::ProjectDirs::from("com", "connmgr", "connmgr").ok_or_else(|| {
                VaultError::Io(std::io::Error::new(
                    ErrorKind::NotFound,
                    "unable to determine local data directory for vault",
                ))
            })?;
        Ok(dirs.data_local_dir().join("vault.cmv"))
    }

    /// Returns `true` if a vault file exists at `path`.
    pub fn exists(path: &Path) -> bool {
        path.is_file()
    }

    /// Initializes a new encrypted vault at `path` protected by `master_password`.
    pub fn initialize(
        path: &Path,
        master_password: &SecretString,
    ) -> Result<VaultSession, VaultError> {
        if fs::symlink_metadata(path).is_ok() {
            return Err(VaultError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "vault file already exists",
            )));
        }

        let header = VaultHeader::new_random();
        let derived_key = derive_key(master_password, &header)?;
        let session = VaultSession {
            path: path.to_path_buf(),
            header,
            derived_key,
            host_passwords: BTreeMap::new(),
            key_passphrases: BTreeMap::new(),
        };

        write_encrypted_session_exclusive(
            &session.path,
            &session.header,
            &session.derived_key,
            &session.host_passwords,
            &session.key_passphrases,
        )?;
        Ok(session)
    }

    /// Unlocks an existing vault at `path` using `master_password` without modifying disk contents.
    pub fn unlock(path: &Path, master_password: &SecretString) -> Result<VaultSession, VaultError> {
        let bytes = fs::read(path)?;
        let (header, ciphertext) = parse_header(&bytes)?;
        let header_bytes = &bytes[..HEADER_LEN];
        let derived_key = derive_key(master_password, &header)?;
        let plaintext = decrypt_with_key(&derived_key, header_bytes, &header, ciphertext)?;

        let mut payload: VaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|_| VaultError::CorruptedFormat("corrupt vault payload"))?;

        let host_passwords = drain_secret_map(&mut payload.host_passwords);
        let key_passphrases = drain_secret_map(&mut payload.key_passphrases);

        Ok(VaultSession {
            path: path.to_path_buf(),
            header,
            derived_key,
            host_passwords,
            key_passphrases,
        })
    }

    /// Attempts automatic unlock via `backend`, returning `Ok(None)` when absent or unavailable.
    pub fn unlock_via_keyring(
        path: &Path,
        backend: &dyn KeyringBackend,
    ) -> Result<Option<VaultSession>, VaultError> {
        let secret = match backend.get_unlock_secret(KEYRING_ACCOUNT) {
            Ok(Some(secret)) => secret,
            Ok(None) | Err(VaultError::KeyringUnavailable(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        Self::unlock(path, &secret).map(Some)
    }

    /// Saves `master_password` into `backend` for seamless future auto-unlock.
    pub fn store_in_keyring(
        backend: &dyn KeyringBackend,
        master_password: &SecretString,
    ) -> Result<(), VaultError> {
        backend.set_unlock_secret(KEYRING_ACCOUNT, master_password)
    }

    /// Removes any cached master unlock secret from `backend`.
    pub fn clear_keyring(backend: &dyn KeyringBackend) -> Result<(), VaultError> {
        backend.delete_unlock_secret(KEYRING_ACCOUNT)
    }
}

/// Zeroizing map key wrapper so host aliases and key paths are wiped when dropped or removed.
#[derive(Clone, PartialEq, Eq)]
struct SecretMapKey(Zeroizing<String>);

impl PartialOrd for SecretMapKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SecretMapKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_str().cmp(other.0.as_str())
    }
}

impl SecretMapKey {
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<&str> for SecretMapKey {
    fn from(s: &str) -> Self {
        Self(Zeroizing::new(s.to_owned()))
    }
}

impl From<String> for SecretMapKey {
    fn from(s: String) -> Self {
        Self(Zeroizing::new(s))
    }
}

impl std::borrow::Borrow<str> for SecretMapKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

/// Unlocked in-memory credential session backed by an encrypted `CMVAULT1` file.
pub struct VaultSession {
    path: PathBuf,
    header: VaultHeader,
    derived_key: Zeroizing<[u8; KEY_LEN]>,
    host_passwords: BTreeMap<SecretMapKey, SecretString>,
    key_passphrases: BTreeMap<SecretMapKey, SecretString>,
}

impl ZeroizeOnDrop for VaultSession {}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.derived_key.zeroize();
        self.host_passwords.clear();
        self.key_passphrases.clear();
    }
}

impl VaultSession {
    /// Stores or replaces the login password for canonical `Host` `alias`.
    pub fn set_host_password(&mut self, alias: &str, pw: SecretString) {
        self.host_passwords.insert(SecretMapKey::from(alias), pw);
    }

    /// Returns the stored login password for `alias`, if present.
    pub fn get_host_password(&self, alias: &str) -> Option<&SecretString> {
        self.host_passwords.get(alias)
    }

    /// Removes the stored login password for `alias`, returning `true` if one existed.
    pub fn remove_host_password(&mut self, alias: &str) -> bool {
        self.host_passwords.remove(alias).is_some()
    }

    /// Returns `true` if a login password is stored for `alias`.
    pub fn has_host_password(&self, alias: &str) -> bool {
        self.host_passwords.contains_key(alias)
    }

    /// Moves a stored host password from `old` alias to `new` alias.
    pub fn rename_host(&mut self, old: &str, new: &str) -> bool {
        if old == new {
            return self.host_passwords.contains_key(old);
        }
        let Some(secret) = self.host_passwords.remove(old) else {
            return false;
        };
        self.host_passwords.insert(SecretMapKey::from(new), secret);
        true
    }

    /// Stores or replaces the passphrase for the private key at `key_path`.
    pub fn set_key_passphrase(&mut self, key_path: &Path, pp: SecretString) {
        let canonical = canonicalize_key_path(key_path);
        self.key_passphrases
            .insert(SecretMapKey::from(canonical), pp);
    }

    /// Returns the stored passphrase for the private key at `key_path`, if present.
    pub fn get_key_passphrase(&self, key_path: &Path) -> Option<&SecretString> {
        let canonical = canonicalize_key_path(key_path);
        self.key_passphrases.get(canonical.as_str())
    }

    /// Removes the stored passphrase for `key_path`, returning `true` if one existed.
    pub fn remove_key_passphrase(&mut self, key_path: &Path) -> bool {
        let canonical = canonicalize_key_path(key_path);
        self.key_passphrases.remove(canonical.as_str()).is_some()
    }

    /// Returns `true` if a passphrase is stored for `key_path`.
    pub fn has_key_passphrase(&self, key_path: &Path) -> bool {
        let canonical = canonicalize_key_path(key_path);
        self.key_passphrases.contains_key(canonical.as_str())
    }

    /// Verifies `current`, rekeys the vault with `next` and a fresh salt, and saves atomically.
    pub fn change_master_password(
        &mut self,
        current: &SecretString,
        next: &SecretString,
    ) -> Result<(), VaultError> {
        let candidate_key = derive_key(current, &self.header)?;
        if !constant_time_eq(&candidate_key, &self.derived_key) {
            return Err(VaultError::WrongPassword);
        }

        let new_header = VaultHeader::new_random();
        let new_key = derive_key(next, &new_header)?;
        write_encrypted_session(
            &self.path,
            &new_header,
            &new_key,
            &self.host_passwords,
            &self.key_passphrases,
        )?;

        self.header = new_header;
        self.derived_key = new_key;
        Ok(())
    }

    /// Encrypts the session payload with a fresh nonce and atomically writes `vault.cmv`.
    pub fn save(&mut self) -> Result<(), VaultError> {
        let fresh_header = self.header.with_fresh_nonce();
        write_encrypted_session(
            &self.path,
            &fresh_header,
            &self.derived_key,
            &self.host_passwords,
            &self.key_passphrases,
        )?;
        self.header = fresh_header;
        Ok(())
    }

    /// Consumes the session and zeroizes all in-memory keys and secrets.
    pub fn lock(self) {
        drop(self);
    }
}

fn drain_secret_map(src: &mut BTreeMap<String, String>) -> BTreeMap<SecretMapKey, SecretString> {
    let taken = std::mem::take(src);
    let mut out = BTreeMap::new();
    for (mut k, mut v) in taken {
        let key = SecretMapKey::from(k.as_str());
        let secret = SecretString::from(v.as_str());
        k.zeroize();
        v.zeroize();
        out.insert(key, secret);
    }
    out
}

fn serialize_and_encrypt_session(
    header: &VaultHeader,
    derived_key: &Zeroizing<[u8; KEY_LEN]>,
    host_passwords: &BTreeMap<SecretMapKey, SecretString>,
    key_passphrases: &BTreeMap<SecretMapKey, SecretString>,
) -> Result<Vec<u8>, VaultError> {
    let mut payload = VaultPayload::default();
    let mut estimated_cap = 64usize;
    for (alias, secret) in host_passwords {
        let s = secret.expose_secret();
        estimated_cap = estimated_cap.saturating_add(alias.as_str().len() * 2 + s.len() * 2 + 16);
        payload
            .host_passwords
            .insert(alias.as_str().to_owned(), s.to_owned());
    }
    for (key_path, secret) in key_passphrases {
        let s = secret.expose_secret();
        estimated_cap =
            estimated_cap.saturating_add(key_path.as_str().len() * 2 + s.len() * 2 + 16);
        payload
            .key_passphrases
            .insert(key_path.as_str().to_owned(), s.to_owned());
    }

    // Pre-size the Zeroizing buffer so serde_json does not leave secret fragments in reallocated chunks.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(estimated_cap));
    serde_json::to_writer(&mut *plaintext, &payload)
        .map_err(|_| VaultError::CorruptedFormat("failed to serialize vault payload"))?;
    drop(payload);

    encrypt_with_key(derived_key, header, &plaintext)
}

fn write_encrypted_session(
    path: &Path,
    header: &VaultHeader,
    derived_key: &Zeroizing<[u8; KEY_LEN]>,
    host_passwords: &BTreeMap<SecretMapKey, SecretString>,
    key_passphrases: &BTreeMap<SecretMapKey, SecretString>,
) -> Result<(), VaultError> {
    let file_bytes =
        serialize_and_encrypt_session(header, derived_key, host_passwords, key_passphrases)?;
    write_atomic_private_file(path, &file_bytes)
}

fn write_encrypted_session_exclusive(
    path: &Path,
    header: &VaultHeader,
    derived_key: &Zeroizing<[u8; KEY_LEN]>,
    host_passwords: &BTreeMap<SecretMapKey, SecretString>,
    key_passphrases: &BTreeMap<SecretMapKey, SecretString>,
) -> Result<(), VaultError> {
    let file_bytes =
        serialize_and_encrypt_session(header, derived_key, host_passwords, key_passphrases)?;
    write_exclusive_private_file(path, &file_bytes)
}

/// Canonicalizes `key_path` when it exists on disk, or normalizes against the nearest existing ancestor.
fn canonicalize_key_path(key_path: &Path) -> String {
    if key_path.as_os_str().is_empty() {
        return String::new();
    }
    let resolved = match fs::canonicalize(key_path) {
        Ok(canon) => canon,
        Err(_) => {
            let abs = if key_path.is_absolute() {
                key_path.to_path_buf()
            } else if let Ok(cwd) = std::env::current_dir() {
                cwd.join(key_path)
            } else {
                key_path.to_path_buf()
            };
            let normalized = normalize_lexical(&abs);
            canonicalize_existing_ancestor(&normalized)
        }
    };
    strip_verbatim_prefix(&resolved)
        .to_string_lossy()
        .into_owned()
}

fn normalize_lexical(path: &Path) -> PathBuf {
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

fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        if let Ok(canon) = fs::canonicalize(cursor) {
            let mut result = canon;
            for part in suffix.iter().rev() {
                result.push(part);
            }
            return result;
        }
        suffix.push(name.to_os_string());
        match cursor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
            _ => break,
        }
    }
    if let Ok(canon) = fs::canonicalize(cursor) {
        let mut result = canon;
        for part in suffix.iter().rev() {
            result.push(part);
        }
        return result;
    }
    path.to_path_buf()
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = s.strip_prefix(r"\\?\")
        {
            if let Some(unc) = stripped.strip_prefix(r"UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn write_atomic_private_file(target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = parent_dir(target);
    ensure_private_dir(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.cmv");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.connmgr.tmp.{}.{seq}",
        std::process::id()
    ));

    if let Err(err) = write_new_private_file(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn write_exclusive_private_file(target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(VaultError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "vault file already exists",
        )));
    }

    let parent = parent_dir(target);
    ensure_private_dir(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.cmv");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.connmgr.tmp.{}.{seq}",
        std::process::id()
    ));

    if let Err(err) = write_new_private_file(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    match fs::hard_link(&tmp_path, target) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            return Err(VaultError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "vault file already exists",
            )));
        }
        Err(err) if err.kind() == ErrorKind::Unsupported => {
            let _ = fs::remove_file(&tmp_path);
            write_new_private_file(target, bytes)?;
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(VaultError::Io(err));
        }
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    enforce_file_permissions(path)?;
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    enforce_dir_permissions(dir)?;
    Ok(())
}

#[cfg(unix)]
fn enforce_dir_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
fn enforce_file_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(windows)]
fn enforce_dir_permissions(path: &Path) -> Result<(), VaultError> {
    set_windows_owner_only_acl(path, true)
}

#[cfg(windows)]
fn enforce_file_permissions(path: &Path) -> Result<(), VaultError> {
    set_windows_owner_only_acl(path, false)
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_dir_permissions(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_file_permissions(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(windows)]
fn set_windows_owner_only_acl(path: &Path, is_dir: bool) -> Result<(), VaultError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
        SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetTokenInformation, NO_INHERITANCE,
        PROTECTED_DACL_SECURITY_INFORMATION, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(VaultError::Io(std::io::Error::last_os_error()));
        }

        struct HandleGuard(HANDLE);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(VaultError::Io(std::io::Error::last_os_error()));
        }

        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(VaultError::Io(std::io::Error::last_os_error()));
        }

        let token_user = std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>());
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: if is_dir {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                NO_INHERITANCE
            },
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: token_user.User.Sid.cast(),
            },
        };

        let mut new_acl: *mut ACL = std::ptr::null_mut();
        let acl_status = SetEntriesInAclW(1, &ea, std::ptr::null(), &mut new_acl);
        if acl_status != ERROR_SUCCESS {
            return Err(VaultError::Io(std::io::Error::from_raw_os_error(
                acl_status as i32,
            )));
        }

        struct AclGuard(*mut ACL);
        impl Drop for AclGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        LocalFree(self.0 as HLOCAL);
                    }
                }
            }
        }
        let _acl_guard = AclGuard(new_acl);

        let wide_path: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let sec_status = SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_acl,
            std::ptr::null(),
        );
        if sec_status != ERROR_SUCCESS {
            return Err(VaultError::Io(std::io::Error::from_raw_os_error(
                sec_status as i32,
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialize_and_drain_zeroize_keys_and_values() {
        let mut payload = VaultPayload::default();
        payload
            .host_passwords
            .insert("prod-secret-host".to_owned(), "super-pw".to_owned());
        payload
            .key_passphrases
            .insert("/home/user/.ssh/id_priv".to_owned(), "key-pp".to_owned());

        let hosts = drain_secret_map(&mut payload.host_passwords);
        let keys = drain_secret_map(&mut payload.key_passphrases);
        assert!(payload.host_passwords.is_empty());
        assert!(payload.key_passphrases.is_empty());

        let header = VaultHeader::new_random();
        let key = Zeroizing::new([0x42u8; KEY_LEN]);
        let encrypted =
            serialize_and_encrypt_session(&header, &key, &hosts, &keys).expect("encrypt");
        let (parsed_header, ciphertext) = parse_header(&encrypted).expect("parse header");
        let decrypted =
            decrypt_with_key(&key, &encrypted[..HEADER_LEN], &parsed_header, ciphertext)
                .expect("decrypt");
        let round_trip: VaultPayload =
            serde_json::from_slice(&decrypted).expect("deserialize round trip");
        assert_eq!(
            round_trip
                .host_passwords
                .get("prod-secret-host")
                .map(String::as_str),
            Some("super-pw")
        );
        assert_eq!(
            round_trip
                .key_passphrases
                .get("/home/user/.ssh/id_priv")
                .map(String::as_str),
            Some("key-pp")
        );
    }
}
