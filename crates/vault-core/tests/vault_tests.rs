use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use vault_core::crypto::{HEADER_LEN, MIN_M_COST_KIB, MIN_P_COST, MIN_T_COST, parse_header};
use vault_core::{ExposeSecret, KeyringBackend, SecretString, VaultError, VaultStore};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "connmgr_vault_test_{prefix}_{}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockKeyring {
    outcome: Mutex<MockKeyringBehavior>,
}

enum MockKeyringBehavior {
    Secret(Option<String>),
    Unavailable(String),
}

impl MockKeyring {
    fn with_secret(secret: &str) -> Self {
        Self {
            outcome: Mutex::new(MockKeyringBehavior::Secret(Some(secret.to_owned()))),
        }
    }

    fn empty() -> Self {
        Self {
            outcome: Mutex::new(MockKeyringBehavior::Secret(None)),
        }
    }

    fn unavailable(reason: &str) -> Self {
        Self {
            outcome: Mutex::new(MockKeyringBehavior::Unavailable(reason.to_owned())),
        }
    }
}

impl KeyringBackend for MockKeyring {
    fn get_unlock_secret(&self, _account: &str) -> Result<Option<SecretString>, VaultError> {
        let guard = self.outcome.lock().expect("lock mock keyring");
        match &*guard {
            MockKeyringBehavior::Secret(Some(s)) => Ok(Some(SecretString::from(s.as_str()))),
            MockKeyringBehavior::Secret(None) => Ok(None),
            MockKeyringBehavior::Unavailable(msg) => {
                Err(VaultError::KeyringUnavailable(msg.clone()))
            }
        }
    }

    fn set_unlock_secret(&self, _account: &str, secret: &SecretString) -> Result<(), VaultError> {
        let mut guard = self.outcome.lock().expect("lock mock keyring");
        match &*guard {
            MockKeyringBehavior::Unavailable(msg) => {
                Err(VaultError::KeyringUnavailable(msg.clone()))
            }
            _ => {
                *guard = MockKeyringBehavior::Secret(Some(secret.expose_secret().to_owned()));
                Ok(())
            }
        }
    }

    fn delete_unlock_secret(&self, _account: &str) -> Result<(), VaultError> {
        let mut guard = self.outcome.lock().expect("lock mock keyring");
        match &*guard {
            MockKeyringBehavior::Unavailable(msg) => {
                Err(VaultError::KeyringUnavailable(msg.clone()))
            }
            _ => {
                *guard = MockKeyringBehavior::Secret(None);
                Ok(())
            }
        }
    }
}

fn secret(s: &str) -> SecretString {
    SecretString::from(s)
}

#[test]
fn initialize_save_unlock_and_full_payload_encryption() {
    let dir = TempDir::new("full_enc");
    let vault_path = dir.path().join("vault.cmv");
    let master = secret("correct-horse-battery-staple");

    assert!(!VaultStore::exists(&vault_path));
    let mut session = VaultStore::initialize(&vault_path, &master).expect("initialize vault");
    assert!(VaultStore::exists(&vault_path));

    session.set_host_password("prod-bastion-01", secret("s3cr3t!"));
    session.set_key_passphrase(Path::new("/tmp/id_ed25519"), secret("key-pass-42"));
    assert!(session.has_host_password("prod-bastion-01"));
    assert!(session.has_key_passphrase(Path::new("/tmp/id_ed25519")));

    session.save().expect("save vault");
    session.lock();

    let raw = fs::read(&vault_path).expect("read raw vault.cmv");
    assert!(
        !raw.windows(b"prod-bastion-01".len())
            .any(|w| w == b"prod-bastion-01"),
        "vault file must not contain plaintext host alias"
    );
    assert!(
        !raw.windows(b"s3cr3t!".len()).any(|w| w == b"s3cr3t!"),
        "vault file must not contain plaintext password"
    );
    assert!(
        !raw.windows(b"id_ed25519".len()).any(|w| w == b"id_ed25519"),
        "vault file must not contain plaintext key path"
    );

    let unlocked = VaultStore::unlock(&vault_path, &master).expect("unlock vault");
    assert_eq!(
        unlocked
            .get_host_password("prod-bastion-01")
            .map(|s| s.expose_secret()),
        Some("s3cr3t!")
    );
    assert_eq!(
        unlocked
            .get_key_passphrase(Path::new("/tmp/id_ed25519"))
            .map(|s| s.expose_secret()),
        Some("key-pass-42")
    );
}

#[test]
fn wrong_password_vs_corrupted_header_or_truncated_file() {
    let dir = TempDir::new("err_distinction");
    let vault_path = dir.path().join("vault.cmv");
    let master = secret("real-master-pw");

    let mut session = VaultStore::initialize(&vault_path, &master).expect("init vault");
    session.set_host_password("db-01", secret("db-secret"));
    session.save().expect("save vault");
    session.lock();

    let original_bytes = fs::read(&vault_path).expect("read original vault");

    // Wrong password -> VaultError::WrongPassword and untouched file
    let err = VaultStore::unlock(&vault_path, &secret("wrong-master-pw"))
        .err()
        .expect("wrong password must fail");
    assert!(
        matches!(err, VaultError::WrongPassword),
        "expected WrongPassword, got {err:?}"
    );
    assert_eq!(
        fs::read(&vault_path).expect("read after wrong pw"),
        original_bytes,
        "failed unlock must never modify vault file"
    );

    // Corrupted magic byte -> CorruptedFormat
    let bad_magic_path = dir.path().join("bad_magic.cmv");
    let mut bad_magic = original_bytes.clone();
    bad_magic[0] ^= 0xFF;
    fs::write(&bad_magic_path, &bad_magic).expect("write bad magic");
    let err = VaultStore::unlock(&bad_magic_path, &master)
        .err()
        .expect("corrupt magic must fail");
    assert!(
        matches!(err, VaultError::CorruptedFormat(_)),
        "expected CorruptedFormat for bad magic, got {err:?}"
    );
    assert_eq!(fs::read(&bad_magic_path).unwrap(), bad_magic);

    // Corrupted version byte -> CorruptedFormat
    let bad_ver_path = dir.path().join("bad_ver.cmv");
    let mut bad_ver = original_bytes.clone();
    bad_ver[8] ^= 0x02;
    fs::write(&bad_ver_path, &bad_ver).expect("write bad version");
    let err = VaultStore::unlock(&bad_ver_path, &master)
        .err()
        .expect("unsupported version must fail");
    assert!(
        matches!(err, VaultError::CorruptedFormat(_)),
        "expected CorruptedFormat for bad version, got {err:?}"
    );

    // Downgraded Argon2id m_cost below floor -> CorruptedFormat
    let downgraded_path = dir.path().join("downgraded.cmv");
    let mut downgraded = original_bytes.clone();
    downgraded[10..14].copy_from_slice(&1024u32.to_le_bytes());
    fs::write(&downgraded_path, &downgraded).expect("write downgraded");
    let err = VaultStore::unlock(&downgraded_path, &master)
        .err()
        .expect("downgraded kdf must fail");
    assert!(
        matches!(err, VaultError::CorruptedFormat(_)),
        "expected CorruptedFormat for downgraded KDF params, got {err:?}"
    );

    // Flipping a nonce (header AAD) byte must reject unlock with WrongPassword and leave file untouched
    let flipped_aad_path = dir.path().join("flipped_aad.cmv");
    let mut flipped_aad = original_bytes.clone();
    flipped_aad[HEADER_LEN - 1] ^= 0x01;
    fs::write(&flipped_aad_path, &flipped_aad).expect("write flipped aad");
    assert!(matches!(
        VaultStore::unlock(&flipped_aad_path, &master),
        Err(VaultError::WrongPassword)
    ));
    assert_eq!(fs::read(&flipped_aad_path).unwrap(), flipped_aad);

    // Truncated header and truncated ciphertext -> CorruptedFormat
    let trunc_header_path = dir.path().join("trunc_header.cmv");
    fs::write(&trunc_header_path, &original_bytes[..HEADER_LEN - 5]).expect("write trunc header");
    let err = VaultStore::unlock(&trunc_header_path, &master)
        .err()
        .expect("truncated header must fail");
    assert!(
        matches!(err, VaultError::CorruptedFormat(_)),
        "expected CorruptedFormat for truncated header, got {err:?}"
    );

    let trunc_tag_path = dir.path().join("trunc_tag.cmv");
    fs::write(&trunc_tag_path, &original_bytes[..HEADER_LEN + 8]).expect("write trunc tag");
    let err = VaultStore::unlock(&trunc_tag_path, &master)
        .err()
        .expect("truncated tag must fail");
    assert!(
        matches!(err, VaultError::CorruptedFormat(_)),
        "expected CorruptedFormat for truncated tag, got {err:?}"
    );
}

#[test]
fn argon2_enforces_minimum_cost_parameters() {
    let dir = TempDir::new("argon2_floor");
    let vault_path = dir.path().join("vault.cmv");
    let master = secret("floor-test-pw");

    let session = VaultStore::initialize(&vault_path, &master).expect("init vault");
    session.lock();

    let raw = fs::read(&vault_path).expect("read vault");
    let (header, _ciphertext) = parse_header(&raw).expect("parse valid header");
    assert!(header.m_cost >= MIN_M_COST_KIB && header.m_cost >= 65_536);
    assert!(header.t_cost >= MIN_T_COST && header.t_cost >= 3);
    assert!(header.p_cost >= MIN_P_COST && header.p_cost >= 1);

    // Verify parse_header rejects downgraded t_cost and p_cost too
    let mut low_t = raw.clone();
    low_t[14..18].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        parse_header(&low_t),
        Err(VaultError::CorruptedFormat(_))
    ));

    let mut low_p = raw;
    low_p[18..22].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        parse_header(&low_p),
        Err(VaultError::CorruptedFormat(_))
    ));
}

#[test]
fn rename_host_migrates_password_and_change_master_password_rekeys() {
    let dir = TempDir::new("rename_rekey");
    let vault_path = dir.path().join("vault.cmv");
    let old_master = secret("old-master-pw");
    let new_master = secret("new-master-pw");

    let mut session = VaultStore::initialize(&vault_path, &old_master).expect("init");
    session.set_host_password("legacy-box", secret("box-pass"));
    assert!(session.rename_host("legacy-box", "prod-box"));
    assert!(!session.has_host_password("legacy-box"));
    assert!(!session.rename_host("nonexistent", "other"));
    assert_eq!(
        session
            .get_host_password("prod-box")
            .map(|s| s.expose_secret()),
        Some("box-pass")
    );

    // Wrong current password rejected
    let wrong_change = session.change_master_password(&secret("bad-current"), &new_master);
    assert!(matches!(wrong_change, Err(VaultError::WrongPassword)));

    // Valid master password change rekeys vault
    session
        .change_master_password(&old_master, &new_master)
        .expect("change master password");
    session.save().expect("save after rekey");
    session.lock();

    assert!(matches!(
        VaultStore::unlock(&vault_path, &old_master),
        Err(VaultError::WrongPassword)
    ));
    let reopened = VaultStore::unlock(&vault_path, &new_master).expect("unlock with new master");
    assert_eq!(
        reopened
            .get_host_password("prod-box")
            .map(|s| s.expose_secret()),
        Some("box-pass")
    );
}

#[test]
fn hybrid_keyring_unlock_and_graceful_fallback() {
    let dir = TempDir::new("keyring_hybrid");
    let vault_path = dir.path().join("vault.cmv");
    let master = secret("keyring-master");

    let mut session = VaultStore::initialize(&vault_path, &master).expect("init");
    session.set_host_password("web-01", secret("web-pw"));
    session.save().expect("save");
    session.lock();

    // 1. Keyring returns secret -> auto-unlocks
    let present = MockKeyring::with_secret("keyring-master");
    let unlocked = VaultStore::unlock_via_keyring(&vault_path, &present)
        .expect("keyring auto-unlock")
        .expect("should return Some(session)");
    assert_eq!(
        unlocked
            .get_host_password("web-01")
            .map(|s| s.expose_secret()),
        Some("web-pw")
    );
    unlocked.lock();

    // 2. Keyring has no entry -> returns Ok(None) to fall back to Master Password prompt
    let empty = MockKeyring::empty();
    let none_res = VaultStore::unlock_via_keyring(&vault_path, &empty)
        .expect("missing keyring entry should not error");
    assert!(none_res.is_none());

    // 3. Keyring unavailable -> graceful fallback to Ok(None)
    let unavailable = MockKeyring::unavailable("secret service dbus socket missing");
    let fallback_res = VaultStore::unlock_via_keyring(&vault_path, &unavailable)
        .expect("unavailable keyring should gracefully fall back to None");
    assert!(fallback_res.is_none());

    // Store and clear via keyring backend
    VaultStore::store_in_keyring(&empty, &master).expect("store in keyring");
    assert!(
        VaultStore::unlock_via_keyring(&vault_path, &empty)
            .expect("unlock after store")
            .is_some()
    );
    VaultStore::clear_keyring(&empty).expect("clear keyring");
    assert!(
        VaultStore::unlock_via_keyring(&vault_path, &empty)
            .expect("empty after clear")
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn vault_file_written_with_0600_permissions_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("unix_perms");
    let vault_path = dir.path().join("vault.cmv");
    let master = secret("perms-master");

    let mut session = VaultStore::initialize(&vault_path, &master).expect("init");
    let init_mode = fs::metadata(&vault_path)
        .expect("metadata after init")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(init_mode, 0o600);

    session.set_host_password("bastion", secret("pw"));
    session.save().expect("save");
    let saved_mode = fs::metadata(&vault_path)
        .expect("metadata after save")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(saved_mode, 0o600);
}

#[test]
fn corrupt_plaintext_json_and_secret_removal_and_path_normalization() {
    use vault_core::crypto::{VaultHeader, derive_key, encrypt_with_key};

    let dir = TempDir::new("json_and_removal");
    let vault_path = dir.path().join("vault.cmv");
    let master = secret("json-test-pw");

    // 1. Valid header + valid AEAD tag over invalid JSON -> CorruptedFormat
    let header = VaultHeader::new_random();
    let key = derive_key(&master, &header).expect("derive");
    let bad_vault = encrypt_with_key(&key, &header, b"{not valid json").expect("encrypt");
    fs::write(&vault_path, &bad_vault).expect("write corrupt json vault");
    let err = VaultStore::unlock(&vault_path, &master)
        .err()
        .expect("corrupt json must fail");
    assert!(matches!(err, VaultError::CorruptedFormat(_)));

    // 2. Initialize refuses to overwrite existing vault
    assert!(VaultStore::initialize(&vault_path, &master).is_err());

    // 3. Path normalization across non-existent -> existing file and removals
    let clean_path = dir.path().join("vault_clean.cmv");
    let mut session = VaultStore::initialize(&clean_path, &master).expect("init clean");
    let key_file = dir.path().join("id_test");
    let unnormalized = dir.path().join("sub").join("..").join("id_test");
    session.set_key_passphrase(&unnormalized, secret("pass-1"));
    assert!(session.has_key_passphrase(&key_file));

    // Create the file on disk and verify lookup still matches canonicalized path
    fs::write(&key_file, b"dummy").expect("write dummy key");
    assert_eq!(
        session
            .get_key_passphrase(&key_file)
            .map(|s| s.expose_secret()),
        Some("pass-1")
    );
    assert!(session.remove_key_passphrase(&key_file));
    assert!(!session.has_key_passphrase(&unnormalized));
    assert!(!session.remove_key_passphrase(&key_file));

    session.set_host_password("host-a", secret("pw-a"));
    assert!(session.remove_host_password("host-a"));
    assert!(!session.has_host_password("host-a"));
    assert!(!session.remove_host_password("host-a"));
}

#[cfg(unix)]
#[test]
fn initialize_rejects_broken_symlink_without_overwriting() {
    let dir = TempDir::new("broken_symlink");
    let target = dir.path().join("nonexistent_target.cmv");
    let vault_path = dir.path().join("vault.cmv");
    std::os::unix::fs::symlink(&target, &vault_path).expect("create dangling symlink");

    let err = VaultStore::initialize(&vault_path, &secret("master-pw-123"))
        .err()
        .expect("initialize must reject dangling symlink");
    assert!(
        matches!(err, VaultError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::AlreadyExists),
        "expected AlreadyExists for broken symlink, got {err:?}"
    );
    assert!(
        fs::symlink_metadata(&vault_path)
            .expect("symlink metadata")
            .file_type()
            .is_symlink(),
        "dangling symlink must not be overwritten"
    );
    assert!(!target.exists(), "target must not be created");
}
