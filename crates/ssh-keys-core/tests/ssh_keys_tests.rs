use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ssh_keys_core::{
    ExposeSecret, GenerateKeyRequest, KeyAlgorithm, KeyError, KeyPermissionStatus, SecretString,
    SshKeyManager,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "connmgr_ssh_keys_test_{prefix}_{}_{seq}",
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

#[test]
fn generate_and_inspect_ed25519_rsa4096_and_ecdsa_with_passphrase() {
    let temp = TempDir::new("gen_inspect");
    let ssh_dir = temp.path().join(".ssh");

    let ed_key = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_ed25519".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "alice@workstation".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate Ed25519 key");

    assert_eq!(ed_key.name, "id_ed25519");
    assert_eq!(ed_key.algorithm, "Ed25519");
    assert_eq!(ed_key.bits, 256);
    assert!(ed_key.fingerprint_sha256.starts_with("SHA256:"));
    assert_eq!(ed_key.comment, "alice@workstation");
    assert!(!ed_key.is_encrypted);
    assert!(ed_key.public_path.is_some());

    let p256_key = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_ecdsa_p256".to_owned(),
        algorithm: KeyAlgorithm::EcdsaP256,
        comment: "alice@ecdsa256".to_owned(),
        passphrase: Some(SecretString::from("correct-horse-battery-staple")),
        overwrite: false,
    })
    .expect("generate passphrase-encrypted ECDSA P-256 key");

    assert_eq!(p256_key.algorithm, "ECDSA");
    assert_eq!(p256_key.bits, 256);
    assert!(p256_key.is_encrypted);
    assert_eq!(p256_key.comment, "alice@ecdsa256");

    let p384_key = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_ecdsa_p384".to_owned(),
        algorithm: KeyAlgorithm::EcdsaP384,
        comment: "alice@ecdsa384".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate ECDSA P-384 key");

    assert_eq!(p384_key.algorithm, "ECDSA");
    assert_eq!(p384_key.bits, 384);
    assert!(!p384_key.is_encrypted);

    // RSA-4096 prime generation takes ~4.5m in unoptimized debug builds vs <1s in release;
    // run it inline in release builds and via the dedicated `#[ignore]` test otherwise.
    let mut expected_count = 3;
    if !cfg!(debug_assertions) {
        let rsa_key = SshKeyManager::generate(&GenerateKeyRequest {
            ssh_dir: ssh_dir.clone(),
            filename: "id_rsa".to_owned(),
            algorithm: KeyAlgorithm::Rsa4096,
            comment: "alice@rsa4096".to_owned(),
            passphrase: None,
            overwrite: false,
        })
        .expect("generate RSA-4096 key");

        assert_eq!(rsa_key.algorithm, "RSA");
        assert_eq!(rsa_key.bits, 4096);
        assert!(!rsa_key.is_encrypted);
        expected_count = 4;
    }

    // Verify encrypted ECDSA key decrypts cleanly with the passphrase via ssh-key directly.
    let loaded_p256 =
        ssh_key::PrivateKey::read_openssh_file(&p256_key.private_path).expect("read encrypted key");
    assert!(loaded_p256.is_encrypted());
    assert!(loaded_p256.decrypt("wrong-passphrase").is_err());
    let decrypted_p256 = loaded_p256
        .decrypt("correct-horse-battery-staple")
        .expect("decrypt with correct passphrase");
    assert!(!decrypted_p256.is_encrypted());
    assert_eq!(decrypted_p256.comment(), "alice@ecdsa256");
    assert_eq!(
        decrypted_p256
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string(),
        p256_key.fingerprint_sha256
    );

    // Verify public key reading matches the .pub file.
    let pub_line = SshKeyManager::read_public_key(&ed_key.private_path).expect("read .pub");
    assert!(pub_line.starts_with("ssh-ed25519 "));
    assert!(pub_line.ends_with(" alice@workstation"));

    // Verify discover reports all generated keys, fingerprints, encryption flags, and linked_hosts.
    let referenced_by = vec![
        ("prod-web".to_owned(), ed_key.private_path.clone()),
        ("bastion".to_owned(), PathBuf::from("id_ed25519")),
        (
            "pub-ref".to_owned(),
            ed_key.public_path.clone().expect("ed pub path"),
        ),
        ("db-primary".to_owned(), p256_key.private_path.clone()),
        ("missing-host".to_owned(), ssh_dir.join("does_not_exist")),
    ];
    let discovered = SshKeyManager::discover(&ssh_dir, &referenced_by).expect("discover keys");
    assert_eq!(discovered.len(), expected_count);

    let found_ed = discovered
        .iter()
        .find(|k| k.name == "id_ed25519")
        .expect("Ed25519 in discover");
    assert_eq!(found_ed.fingerprint_sha256, ed_key.fingerprint_sha256);
    assert!(!found_ed.is_encrypted);
    assert_eq!(
        found_ed.linked_hosts,
        vec!["prod-web", "bastion", "pub-ref"]
    );

    let found_p256 = discovered
        .iter()
        .find(|k| k.name == "id_ecdsa_p256")
        .expect("ECDSA P-256 in discover");
    assert_eq!(found_p256.fingerprint_sha256, p256_key.fingerprint_sha256);
    assert!(found_p256.is_encrypted);
    assert_eq!(found_p256.comment, "alice@ecdsa256");
    assert_eq!(found_p256.linked_hosts, vec!["db-primary"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir_mode = fs::metadata(&ssh_dir)
            .expect("ssh_dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        for k in &discovered {
            assert_eq!(k.permission_status, KeyPermissionStatus::Secure);
            let priv_mode = fs::metadata(&k.private_path)
                .expect("private key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(priv_mode, 0o600);
            let pub_path = k.public_path.as_ref().expect("pub path exists");
            let pub_mode = fs::metadata(pub_path)
                .expect("pub key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(pub_mode, 0o644);
        }
    }
}

#[test]
fn discover_skips_non_key_files_and_flags_permissive_keys() {
    let temp = TempDir::new("non_key_perms");
    let ssh_dir = temp.path().join(".ssh");

    let key = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_ed25519".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "perm-test".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate key");

    // Place standard OpenSSH non-key files, backup directory, and binary garbage alongside the key.
    fs::write(
        ssh_dir.join("known_hosts"),
        "example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti\n",
    )
    .expect("write known_hosts");
    fs::write(
        ssh_dir.join("authorized_keys"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti user@host\n",
    )
    .expect("write authorized_keys");
    fs::write(ssh_dir.join("config"), "Host prod\n  HostName 10.0.0.1\n").expect("write config");
    fs::create_dir_all(ssh_dir.join(".connmgr-backups")).expect("create backups dir");
    fs::write(
        ssh_dir.join(".connmgr-backups").join("config-20260101.bak"),
        "backup",
    )
    .expect("write backup file");
    fs::write(
        ssh_dir.join("random_garbage.bin"),
        [0x00, 0xff, 0xfe, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a],
    )
    .expect("write binary garbage");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key.private_path, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
    }

    let discovered = SshKeyManager::discover(&ssh_dir, &[]).expect("discover ignores non-keys");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].private_path, key.private_path);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            discovered[0].permission_status,
            KeyPermissionStatus::TooPermissive(0o644)
        );

        SshKeyManager::fix_permissions(&key.private_path).expect("fix_permissions");

        let fixed_mode = fs::metadata(&key.private_path)
            .expect("metadata after fix")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(fixed_mode, 0o600);

        let rediscovered = SshKeyManager::discover(&ssh_dir, &[]).expect("rediscover");
        assert_eq!(rediscovered.len(), 1);
        assert_eq!(
            rediscovered[0].permission_status,
            KeyPermissionStatus::Secure
        );
    }
}

#[test]
fn generate_refuses_overwrite_unless_explicitly_requested() {
    let temp = TempDir::new("overwrite");
    let ssh_dir = temp.path().join(".ssh");

    let first = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_test".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "first".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("initial generation");

    let err = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_test".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "second".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect_err("must refuse overwrite when overwrite == false");
    assert!(matches!(err, KeyError::AlreadyExists(_)));

    // Also refuse if only the .pub file already exists.
    let orphan_pub_priv = ssh_dir.join("id_orphan");
    let orphan_pub = ssh_dir.join("id_orphan.pub");
    fs::write(&orphan_pub, "existing public key\n").expect("write orphan pub");
    let pub_err = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_orphan".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "orphan".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect_err("must refuse overwrite when .pub exists");
    assert!(matches!(pub_err, KeyError::AlreadyExists(_)));
    assert!(!orphan_pub_priv.exists());

    // Also refuse overwriting a broken symlink when overwrite == false.
    #[cfg(unix)]
    {
        let broken_link = ssh_dir.join("id_broken_link");
        std::os::unix::fs::symlink(ssh_dir.join("does_not_exist"), &broken_link)
            .expect("create broken symlink");
        let link_err = SshKeyManager::generate(&GenerateKeyRequest {
            ssh_dir: ssh_dir.clone(),
            filename: "id_broken_link".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "broken-link".to_owned(),
            passphrase: None,
            overwrite: false,
        })
        .expect_err("must refuse overwriting broken symlink");
        assert!(matches!(link_err, KeyError::AlreadyExists(_)));
    }

    // With overwrite == true, key is replaced cleanly.
    let replaced = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir,
        filename: "id_test".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "replaced".to_owned(),
        passphrase: None,
        overwrite: true,
    })
    .expect("overwrite == true should succeed");

    assert_eq!(replaced.comment, "replaced");
    assert_ne!(replaced.fingerprint_sha256, first.fingerprint_sha256);
}

#[test]
fn delete_key_pair_removes_both_private_and_pub() {
    let temp = TempDir::new("delete_pair");
    let ssh_dir = temp.path().join(".ssh");

    let generated = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_delete_me".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "delete-test".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate key pair");

    let pub_path = generated.public_path.clone().expect("pub path");
    assert!(generated.private_path.exists());
    assert!(pub_path.exists());

    SshKeyManager::delete_key_pair(&generated.private_path).expect("delete key pair");
    assert!(!generated.private_path.exists());
    assert!(!pub_path.exists());
    assert!(
        SshKeyManager::discover(&ssh_dir, &[])
            .expect("discover after delete")
            .is_empty()
    );

    // Deleting a non-existent private key returns NotFound.
    let missing_err = SshKeyManager::delete_key_pair(&generated.private_path)
        .expect_err("deleting missing key returns NotFound");
    assert!(matches!(missing_err, KeyError::NotFound(_)));
}

#[test]
fn generate_rejects_path_traversal_filenames() {
    let temp = TempDir::new("traversal");
    let ssh_dir = temp.path().join(".ssh");

    for bad_name in [
        "",
        "   ",
        " id_test",
        "id_test ",
        ".",
        "..",
        "../outside",
        "nested/key",
        "nested\\key",
        "foo..bar",
        "bad\0name",
    ] {
        let err = SshKeyManager::generate(&GenerateKeyRequest {
            ssh_dir: ssh_dir.clone(),
            filename: bad_name.to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "bad".to_owned(),
            passphrase: None,
            overwrite: false,
        })
        .expect_err(&format!("expected InvalidFilename for {bad_name:?}"));
        assert!(
            matches!(err, KeyError::InvalidFilename(_)),
            "expected InvalidFilename for {bad_name:?}, got {err:?}"
        );
    }

    assert!(!temp.path().join("outside").exists());
}

#[test]
fn discover_missing_dir_and_dot_filename_public_key_fallback() {
    let temp = TempDir::new("fallback");
    let missing_dir = temp.path().join("nonexistent_ssh");
    let empty = SshKeyManager::discover(&missing_dir, &[]).expect("missing dir returns empty");
    assert!(empty.is_empty());

    // Dotted key filename (`prod.server.key`) maps to `prod.server.key.pub` (not `prod.server.pub`).
    let ssh_dir = temp.path().join(".ssh");
    let dotted = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "prod.server.key".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "prod-dotted".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate dotted key");

    let expected_pub = ssh_dir.join("prod.server.key.pub");
    assert_eq!(dotted.public_path.as_deref(), Some(expected_pub.as_path()));
    assert!(expected_pub.exists());

    // Removing `.pub` still allows `read_public_key` to derive the OpenSSH public key from the private key.
    fs::remove_file(&expected_pub).expect("remove .pub");
    let derived_pub =
        SshKeyManager::read_public_key(&dotted.private_path).expect("derive pub from private");
    assert!(derived_pub.starts_with("ssh-ed25519 "));
    assert!(derived_pub.ends_with(" prod-dotted"));

    // Also verify `SecretString` re-export works cleanly.
    let secret = SecretString::from("test");
    assert_eq!(secret.expose_secret(), "test");

    // External key outside `ssh_dir` referenced via `referenced_by` is also discovered.
    let external_dir = temp.path().join("external_keys");
    let external_key = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: external_dir,
        filename: "deploy_ext".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "ext".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate external key");

    let discovered_with_ext = SshKeyManager::discover(
        &ssh_dir,
        &[("deploy-box".to_owned(), external_key.private_path.clone())],
    )
    .expect("discover includes external referenced key");
    let found_ext = discovered_with_ext
        .iter()
        .find(|k| k.private_path == external_key.private_path)
        .expect("external key discovered");
    assert_eq!(found_ext.linked_hosts, vec!["deploy-box"]);
}

#[test]
#[ignore = "RSA-4096 prime generation takes ~4.5m in debug builds; run with --release -- --ignored"]
fn generate_and_inspect_rsa4096() {
    let temp = TempDir::new("rsa4096");
    let ssh_dir = temp.path().join(".ssh");

    let rsa_key = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_rsa".to_owned(),
        algorithm: KeyAlgorithm::Rsa4096,
        comment: "rsa4096@test".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate RSA-4096 key");

    assert_eq!(rsa_key.algorithm, "RSA");
    assert_eq!(rsa_key.bits, 4096);
    assert!(rsa_key.fingerprint_sha256.starts_with("SHA256:"));
    assert!(!rsa_key.is_encrypted);

    let discovered = SshKeyManager::discover(&ssh_dir, &[]).expect("discover RSA-4096");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].bits, 4096);
    assert_eq!(discovered[0].algorithm, "RSA");
}

#[test]
fn generate_rejects_reserved_ssh_filenames() {
    let temp = TempDir::new("reserved_names");
    let ssh_dir = temp.path().join(".ssh");

    for reserved in [
        "config",
        "CONFIG",
        "known_hosts",
        "known_hosts.old",
        "authorized_keys",
        "authorized_keys2",
        "environment",
        "rc",
        ".DS_Store",
        "Thumbs.db",
        ".connmgr-backups",
        "id_ed25519.pub",
        "id_ed25519.PUB",
        "config.bak",
        "x.connmgr.tmp.1",
    ] {
        let err = SshKeyManager::generate(&GenerateKeyRequest {
            ssh_dir: ssh_dir.clone(),
            filename: reserved.to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "reserved-test".to_owned(),
            passphrase: None,
            overwrite: true,
        })
        .expect_err(&format!("expected InvalidFilename for {reserved:?}"));
        assert!(
            matches!(err, KeyError::InvalidFilename(_)),
            "expected InvalidFilename for {reserved:?}, got {err:?}"
        );
    }
}

#[test]
fn generate_rolls_back_private_key_on_overwrite_pub_failure() {
    let temp = TempDir::new("overwrite_rollback");
    let ssh_dir = temp.path().join(".ssh");

    // Overwrite rollback: create an existing key, remove its .pub and replace .pub with a directory
    // so writing .pub fails; private key must be rolled back to its original bytes.
    let initial = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_rollback".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "original".to_owned(),
        passphrase: None,
        overwrite: false,
    })
    .expect("generate initial key");
    let orig_priv_bytes = fs::read(&initial.private_path).expect("read original private key");
    let pub_path = initial.public_path.expect("pub path");
    fs::remove_file(&pub_path).expect("remove .pub");
    fs::create_dir(&pub_path).expect("replace .pub with directory to force failure");

    let err = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_rollback".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "replacement".to_owned(),
        passphrase: None,
        overwrite: true,
    })
    .expect_err("generate must fail when .pub target is a directory");
    let _ = err;
    assert_eq!(
        fs::read(&initial.private_path).expect("read private key after rollback"),
        orig_priv_bytes,
        "failed overwrite must roll back private key to previous bytes"
    );

    // Also when overwrite == true for a brand-new key whose .pub is a directory, private_path must not linger.
    let fresh_pub_dir = ssh_dir.join("id_fresh_fail.pub");
    fs::create_dir(&fresh_pub_dir).expect("create blocking .pub dir");
    let _ = SshKeyManager::generate(&GenerateKeyRequest {
        ssh_dir: ssh_dir.clone(),
        filename: "id_fresh_fail".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: "fresh".to_owned(),
        passphrase: None,
        overwrite: true,
    })
    .expect_err("must fail when .pub is a directory");
    assert!(
        !ssh_dir.join("id_fresh_fail").exists(),
        "failed fresh overwrite must not leave orphan private key"
    );
}
