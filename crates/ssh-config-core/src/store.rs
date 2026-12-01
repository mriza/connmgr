//! Atomic file store, external modification detection, and 20-backup rotation.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::SshConfigDoc;

const BACKUP_RETENTION_LIMIT: usize = 20;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
static BACKUP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors produced by [`SshConfigStore`] operations and document indexing.
#[derive(Debug)]
pub enum ConfigError {
    /// Failed to resolve the current user's home directory.
    HomeDirUnavailable,
    /// Provided `Host` block index is out of bounds.
    HostIndexOutOfBounds(usize),
    /// Provided backup path does not refer to a valid backup file.
    InvalidBackupPath(PathBuf),
    /// Filesystem I/O operation failed.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Configuration file contents are not valid UTF-8.
    InvalidUtf8 {
        path: PathBuf,
        source: std::string::FromUtf8Error,
    },
    /// Failed to enforce strict owner-only permissions/ACLs.
    Security(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HomeDirUnavailable => write!(f, "unable to determine user home directory"),
            Self::HostIndexOutOfBounds(index) => write!(f, "host index {index} out of bounds"),
            Self::InvalidBackupPath(path) => {
                write!(f, "invalid backup path '{}'", path.display())
            }
            Self::Io { path, source } => {
                write!(f, "I/O error on '{}': {source}", path.display())
            }
            Self::InvalidUtf8 { path, source } => {
                write!(f, "file '{}' is not valid UTF-8: {source}", path.display())
            }
            Self::Security(msg) => write!(f, "security permission error: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidUtf8 { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Outcome of an atomic config save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
    /// File was written atomically; `backup_path` is `Some` if an existing file was backed up.
    Saved { backup_path: Option<PathBuf> },
    /// Disk contents changed externally since load; no overwrite occurred.
    ExternalConflict { disk_sha256: [u8; 32] },
}

/// Loaded OpenSSH configuration along with its load-time disk integrity metadata.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub path: PathBuf,
    pub doc: SshConfigDoc,
    pub loaded_sha256: [u8; 32],
    pub loaded_mtime: Option<SystemTime>,
}

/// Metadata for a backup snapshot in `.connmgr-backups/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEntry {
    pub path: PathBuf,
    pub timestamp_label: String,
    pub size_bytes: u64,
}

/// Atomic file store for `~/.ssh/config` with rolling backups.
pub struct SshConfigStore;

impl SshConfigStore {
    /// Returns the default `~/.ssh/config` path for the current user.
    pub fn default_path() -> Result<PathBuf, ConfigError> {
        let base = directories::BaseDirs::new().ok_or(ConfigError::HomeDirUnavailable)?;
        Ok(base.home_dir().join(".ssh").join("config"))
    }

    /// Loads `path` into a [`LoadedConfig`], returning an empty document if the file does not exist yet.
    pub fn load(path: &Path) -> Result<LoadedConfig, ConfigError> {
        match fs::read(path) {
            Ok(bytes) => {
                let loaded_sha256 = sha256_bytes(&bytes);
                let loaded_mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
                let text = String::from_utf8(bytes).map_err(|source| ConfigError::InvalidUtf8 {
                    path: path.to_path_buf(),
                    source,
                })?;
                Ok(LoadedConfig {
                    path: path.to_path_buf(),
                    doc: SshConfigDoc::parse(&text),
                    loaded_sha256,
                    loaded_mtime,
                })
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(LoadedConfig {
                path: path.to_path_buf(),
                doc: SshConfigDoc::parse(""),
                loaded_sha256: sha256_bytes(b""),
                loaded_mtime: None,
            }),
            Err(source) => Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Saves `loaded` atomically, checking for external changes unless `force_overwrite` is true.
    pub fn save_atomic(
        loaded: &mut LoadedConfig,
        force_overwrite: bool,
    ) -> Result<SaveOutcome, ConfigError> {
        let empty_hash = sha256_bytes(b"");
        let absent_at_load = loaded.loaded_mtime.is_none() && loaded.loaded_sha256 == empty_hash;

        let previous_disk_bytes = match fs::read(&loaded.path) {
            Ok(disk_bytes) => {
                let disk_sha256 = sha256_bytes(&disk_bytes);
                if !force_overwrite && (absent_at_load || disk_sha256 != loaded.loaded_sha256) {
                    return Ok(SaveOutcome::ExternalConflict { disk_sha256 });
                }
                Some(disk_bytes)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !force_overwrite && !absent_at_load {
                    return Ok(SaveOutcome::ExternalConflict {
                        disk_sha256: empty_hash,
                    });
                }
                None
            }
            Err(source) => {
                return Err(ConfigError::Io {
                    path: loaded.path.clone(),
                    source,
                });
            }
        };

        let parent_dir = config_parent_dir(&loaded.path);
        let enforce_existing_parent = parent_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == ".ssh");
        ensure_private_dir(parent_dir, enforce_existing_parent)?;

        let backup_path = if let Some(prev_bytes) = previous_disk_bytes {
            Some(create_and_rotate_backup(&loaded.path, &prev_bytes)?)
        } else {
            None
        };

        let serialized = loaded.doc.serialize();
        let new_bytes = serialized.as_bytes();
        write_atomic_file(&loaded.path, new_bytes)?;

        loaded.loaded_sha256 = sha256_bytes(new_bytes);
        loaded.loaded_mtime = fs::metadata(&loaded.path)
            .ok()
            .and_then(|m| m.modified().ok());

        Ok(SaveOutcome::Saved { backup_path })
    }

    /// Lists available backup snapshots for `config_path`, newest first.
    pub fn list_backups(config_path: &Path) -> Result<Vec<BackupEntry>, ConfigError> {
        let backup_dir = backups_dir_for(config_path);
        let read_dir = match fs::read_dir(&backup_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(ConfigError::Io {
                    path: backup_dir,
                    source,
                });
            }
        };

        let mut entries = Vec::new();
        for entry_res in read_dir {
            let entry = entry_res.map_err(|source| ConfigError::Io {
                path: backup_dir.clone(),
                source,
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_backup_filename(name) {
                continue;
            }
            let meta = entry.metadata().map_err(|source| ConfigError::Io {
                path: path.clone(),
                source,
            })?;
            if !meta.is_file() {
                continue;
            }
            entries.push(BackupEntry {
                timestamp_label: parse_label_from_filename(name),
                size_bytes: meta.len(),
                path,
            });
        }

        entries.sort_by(|a, b| {
            let name_a = a.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let name_b = b.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name_b.cmp(name_a)
        });
        Ok(entries)
    }

    /// Restores `backup_path` atomically over `config_path`.
    pub fn restore_backup(config_path: &Path, backup_path: &Path) -> Result<(), ConfigError> {
        let meta = fs::metadata(backup_path)
            .map_err(|_| ConfigError::InvalidBackupPath(backup_path.to_path_buf()))?;
        if !meta.is_file() {
            return Err(ConfigError::InvalidBackupPath(backup_path.to_path_buf()));
        }

        let backup_bytes = fs::read(backup_path).map_err(|source| ConfigError::Io {
            path: backup_path.to_path_buf(),
            source,
        })?;
        if let Err(err) = String::from_utf8(backup_bytes.clone()) {
            return Err(ConfigError::InvalidUtf8 {
                path: backup_path.to_path_buf(),
                source: err,
            });
        }

        let parent_dir = config_parent_dir(config_path);
        let enforce_existing_parent = parent_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == ".ssh");
        ensure_private_dir(parent_dir, enforce_existing_parent)?;

        match fs::read(config_path) {
            Ok(current_bytes) => {
                create_and_rotate_backup(config_path, &current_bytes)?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ConfigError::Io {
                    path: config_path.to_path_buf(),
                    source,
                });
            }
        }

        write_atomic_file(config_path, &backup_bytes)
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn config_parent_dir(config_path: &Path) -> &Path {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn backups_dir_for(config_path: &Path) -> PathBuf {
    config_parent_dir(config_path).join(".connmgr-backups")
}

fn is_backup_filename(name: &str) -> bool {
    name.starts_with("config-") && name.ends_with(".bak")
}

fn create_and_rotate_backup(config_path: &Path, prev_bytes: &[u8]) -> Result<PathBuf, ConfigError> {
    let backup_dir = backups_dir_for(config_path);
    ensure_private_dir(&backup_dir, true)?;

    let seq = BACKUP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stamp = format_backup_stamp(SystemTime::now(), seq);
    let backup_path = backup_dir.join(format!("config-{stamp}.bak"));
    write_new_private_file(&backup_path, prev_bytes)?;

    rotate_backups(&backup_dir)?;
    Ok(backup_path)
}

fn rotate_backups(backup_dir: &Path) -> Result<(), ConfigError> {
    let mut files: Vec<PathBuf> = Vec::new();
    let entries = fs::read_dir(backup_dir).map_err(|source| ConfigError::Io {
        path: backup_dir.to_path_buf(),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| ConfigError::Io {
            path: backup_dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_backup_filename(name) && entry.metadata().map(|m| m.is_file()).unwrap_or(false) {
            files.push(path);
        }
    }

    if files.len() <= BACKUP_RETENTION_LIMIT {
        return Ok(());
    }

    files.sort_by(|a, b| {
        let name_a = a.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let name_b = b.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name_a.cmp(name_b)
    });

    let excess = files.len() - BACKUP_RETENTION_LIMIT;
    for old_path in files.into_iter().take(excess) {
        fs::remove_file(&old_path).map_err(|source| ConfigError::Io {
            path: old_path,
            source,
        })?;
    }
    Ok(())
}

fn write_atomic_file(target: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let parent = config_parent_dir(target);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.connmgr.tmp.{}.{seq}",
        std::process::id()
    ));

    if let Err(err) = write_new_private_file(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(source) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: target.to_path_buf(),
            source,
        });
    }

    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    drop(file);

    enforce_file_permissions(path)?;
    Ok(())
}

fn ensure_private_dir(dir: &Path, enforce_existing: bool) -> Result<(), ConfigError> {
    let existed = dir.exists();
    if !existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|source| ConfigError::Io {
                    path: dir.to_path_buf(),
                    source,
                })?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir).map_err(|source| ConfigError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
        }
    }

    if !existed || enforce_existing {
        enforce_dir_permissions(dir)?;
    }
    Ok(())
}

#[cfg(unix)]
fn enforce_dir_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn enforce_file_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(windows)]
fn enforce_dir_permissions(path: &Path) -> Result<(), ConfigError> {
    set_windows_owner_only_acl(path, true)
}

#[cfg(windows)]
fn enforce_file_permissions(path: &Path) -> Result<(), ConfigError> {
    set_windows_owner_only_acl(path, false)
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_dir_permissions(_path: &Path) -> Result<(), ConfigError> {
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_file_permissions(_path: &Path) -> Result<(), ConfigError> {
    Ok(())
}

#[cfg(windows)]
fn set_windows_owner_only_acl(path: &Path, is_dir: bool) -> Result<(), ConfigError> {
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
            return Err(ConfigError::Security(
                "OpenProcessToken failed when setting owner-only ACL".to_owned(),
            ));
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
            return Err(ConfigError::Security(
                "GetTokenInformation size query failed".to_owned(),
            ));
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
            return Err(ConfigError::Security(
                "GetTokenInformation failed when querying current user SID".to_owned(),
            ));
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
            return Err(ConfigError::Security(format!(
                "SetEntriesInAclW failed with code {acl_status}"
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
            return Err(ConfigError::Security(format!(
                "SetNamedSecurityInfoW failed with code {sec_status}"
            )));
        }
    }

    Ok(())
}

fn format_backup_stamp(now: SystemTime, seq: u64) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_ymdhms(total_secs);
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}-{millis:03}-{seq:06}")
}

fn parse_label_from_filename(name: &str) -> String {
    let core = name
        .strip_prefix("config-")
        .and_then(|s| s.strip_suffix(".bak"))
        .unwrap_or(name);
    let parts: Vec<&str> = core.split('-').collect();
    if parts.len() >= 3 && parts[0].len() == 8 && parts[1].len() == 6 {
        let d = parts[0];
        let t = parts[1];
        let ms = parts[2];
        return format!(
            "{}-{}-{} {}:{}:{}.{} UTC",
            &d[0..4],
            &d[4..6],
            &d[6..8],
            &t[0..2],
            &t[2..4],
            &t[4..6],
            ms
        );
    }
    core.to_owned()
}

/// Converts UNIX epoch seconds to UTC `(year, month, day, hour, minute, second)`.
fn unix_secs_to_utc_ymdhms(total_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = (total_secs % 86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, minute, second)
}
