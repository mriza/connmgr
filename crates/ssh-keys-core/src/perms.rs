//! Strict OS permissions, atomic key file creation, and ACL enforcement.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{KeyError, KeyPermissionStatus};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
enum FileVisibility {
    Private,
    Public,
}

/// Ensures `dir` exists as a directory and enforces `0700` (Unix) or owner-only DACL (Windows).
pub(crate) fn ensure_ssh_dir(dir: &Path) -> Result<(), KeyError> {
    match fs::metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(KeyError::Io {
                    path: dir.to_path_buf(),
                    source: std::io::Error::new(
                        ErrorKind::AlreadyExists,
                        "SSH directory path exists and is not a directory",
                    ),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|source| KeyError::Io {
                        path: dir.to_path_buf(),
                        source,
                    })?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|source| KeyError::Io {
                    path: dir.to_path_buf(),
                    source,
                })?;
            }
        }
        Err(source) => {
            return Err(KeyError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    }

    enforce_dir_permissions(dir)
}

/// Enforces `0600` (Unix) or owner-only DACL (Windows) on an existing private key file.
pub(crate) fn enforce_private_key_permissions(path: &Path) -> Result<(), KeyError> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => enforce_private_file_permissions(path),
        Ok(_) => Err(KeyError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::InvalidInput,
                "private key path is not a regular file",
            ),
        }),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Err(KeyError::NotFound(path.to_path_buf()))
        }
        Err(source) => Err(KeyError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Inspects permissions of a private key file on the current OS.
pub(crate) fn check_private_key_permissions(path: &Path) -> KeyPermissionStatus {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    KeyPermissionStatus::TooPermissive(mode)
                } else {
                    KeyPermissionStatus::Secure
                }
            }
            Err(_) => KeyPermissionStatus::Unknown,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        KeyPermissionStatus::Unknown
    }
}

/// Writes a private key file atomically with strict `0600` (Unix) / owner-only DACL (Windows).
pub(crate) fn write_private_key_atomically(
    path: &Path,
    bytes: &[u8],
    overwrite: bool,
) -> Result<(), KeyError> {
    write_file_atomically(path, bytes, overwrite, FileVisibility::Private)
}

/// Writes a public key file atomically with `0644` (Unix) permissions.
pub(crate) fn write_public_key_atomically(
    path: &Path,
    bytes: &[u8],
    overwrite: bool,
) -> Result<(), KeyError> {
    write_file_atomically(path, bytes, overwrite, FileVisibility::Public)
}

fn write_file_atomically(
    target: &Path,
    bytes: &[u8],
    overwrite: bool,
    visibility: FileVisibility,
) -> Result<(), KeyError> {
    if !overwrite && fs::symlink_metadata(target).is_ok() {
        return Err(KeyError::AlreadyExists(target.to_path_buf()));
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ssh_key");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.connmgr.tmp.{}.{seq}",
        std::process::id()
    ));

    if let Err(err) = write_new_file(&tmp_path, bytes, visibility) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if overwrite {
        if let Err(source) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(KeyError::Io {
                path: target.to_path_buf(),
                source,
            });
        }
    } else {
        match fs::hard_link(&tmp_path, target) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                return Err(KeyError::AlreadyExists(target.to_path_buf()));
            }
            Err(err) if err.kind() == ErrorKind::Unsupported => {
                let _ = fs::remove_file(&tmp_path);
                write_new_file(target, bytes, visibility).map_err(|e| match e {
                    KeyError::Io { source, .. } if source.kind() == ErrorKind::AlreadyExists => {
                        KeyError::AlreadyExists(target.to_path_buf())
                    }
                    other => other,
                })?;
            }
            Err(source) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(KeyError::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
        }
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn write_new_file(path: &Path, bytes: &[u8], visibility: FileVisibility) -> Result<(), KeyError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mode = match visibility {
            FileVisibility::Private => 0o600,
            FileVisibility::Public => 0o644,
        };
        opts.mode(mode);
    }

    let mut file = opts.open(path).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    #[cfg(windows)]
    if matches!(visibility, FileVisibility::Private) {
        enforce_private_file_permissions(path)?;
    }

    file.write_all(bytes).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    drop(file);

    match visibility {
        FileVisibility::Private => enforce_private_file_permissions(path)?,
        FileVisibility::Public => enforce_public_file_permissions(path)?,
    }

    Ok(())
}

#[cfg(unix)]
fn enforce_dir_permissions(path: &Path) -> Result<(), KeyError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn enforce_private_file_permissions(path: &Path) -> Result<(), KeyError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn enforce_public_file_permissions(path: &Path) -> Result<(), KeyError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).map_err(|source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(windows)]
fn enforce_dir_permissions(path: &Path) -> Result<(), KeyError> {
    set_windows_owner_only_acl(path, true)
}

#[cfg(windows)]
fn enforce_private_file_permissions(path: &Path) -> Result<(), KeyError> {
    set_windows_owner_only_acl(path, false)
}

#[cfg(windows)]
fn enforce_public_file_permissions(_path: &Path) -> Result<(), KeyError> {
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_dir_permissions(_path: &Path) -> Result<(), KeyError> {
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_private_file_permissions(_path: &Path) -> Result<(), KeyError> {
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn enforce_public_file_permissions(_path: &Path) -> Result<(), KeyError> {
    Ok(())
}

#[cfg(windows)]
fn set_windows_owner_only_acl(path: &Path, is_dir: bool) -> Result<(), KeyError> {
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
            return Err(KeyError::Security(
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
            return Err(KeyError::Security(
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
            return Err(KeyError::Security(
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
            return Err(KeyError::Security(format!(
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
            return Err(KeyError::Security(format!(
                "SetNamedSecurityInfoW failed with code {sec_status}"
            )));
        }
    }

    Ok(())
}
