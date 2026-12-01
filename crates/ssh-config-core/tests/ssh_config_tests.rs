use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ssh_config_core::{
    ForwardRule, HostDraft, SaveOutcome, SshConfigDoc, SshConfigStore, ValidationError,
    parse_and_validate_port,
};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
}

#[test]
fn round_trip_preserves_crlf_equals_comments_match_and_include() {
    let raw = concat!(
        "# Global SSH configuration\r\n",
        "Include conf.d/*.conf\r\n",
        "AddKeysToAgent yes\r\n",
        "\r\n",
        "Match host *.internal\r\n",
        "  User internal-ops\r\n",
        "  Port 2202\r\n",
        "\r\n",
        "Host web-1 web-1.prod # prod\r\n",
        "  hostname 10.0.0.1 # primary\r\n",
        "  Port=2222\r\n",
        "  User deploy\r\n",
        "  IdentityFile ~/.ssh/id_ed25519\r\n",
        "  IdentitiesOnly yes\r\n",
        "  LocalForward 8080 127.0.0.1:80\r\n",
        "\r\n",
        "# Trailing file comment\r\n",
    );

    let doc = SshConfigDoc::parse(raw);
    assert_eq!(doc.serialize(), raw);

    let hosts = doc.hosts();
    assert_eq!(hosts.len(), 1);
    let web = &hosts[0];
    assert_eq!(web.index, 0);
    assert_eq!(web.primary_alias, "web-1");
    assert!(!web.is_wildcard);
    assert_eq!(
        web.draft.patterns,
        vec!["web-1".to_owned(), "web-1.prod".to_owned()]
    );
    assert_eq!(web.draft.hostname.as_deref(), Some("10.0.0.1"));
    assert_eq!(web.draft.port, Some(2222));
    assert_eq!(web.draft.user.as_deref(), Some("deploy"));
    assert_eq!(
        web.draft.identity_files,
        vec!["~/.ssh/id_ed25519".to_owned()]
    );
    assert_eq!(web.draft.identities_only, Some(true));
    assert_eq!(
        web.draft.local_forwards,
        vec![ForwardRule {
            bind_and_target: "8080 127.0.0.1:80".to_owned(),
        }]
    );
}

#[test]
fn upsert_host_edits_targeted_directives_without_touching_neighbors_or_unknown_directives() {
    let raw = concat!(
        "# Neighbor section\n",
        "Host bastion\n",
        "  HostName 192.0.2.10\n",
        "  User ops\n",
        "\n",
        "# App target\n",
        "Host app-prod\n",
        "  HostName 10.0.1.50 # keep comment\n",
        "  Port=2222\n",
        "  User admin # original user\n",
        "  ControlMaster auto # untouched unknown\n",
        "\n",
        "Host db-prod\n",
        "  HostName 10.0.2.50\n",
    );

    let mut doc = SshConfigDoc::parse(raw);
    let mut draft = doc.hosts()[1].draft.clone();
    draft.port = Some(2200);
    draft.user = Some("deploy".to_owned());

    let updated_idx = doc
        .upsert_host(Some(1), &draft)
        .expect("valid host edit should succeed");
    assert_eq!(updated_idx, 1);

    let serialized = doc.serialize();
    let expected = concat!(
        "# Neighbor section\n",
        "Host bastion\n",
        "  HostName 192.0.2.10\n",
        "  User ops\n",
        "\n",
        "# App target\n",
        "Host app-prod\n",
        "  HostName 10.0.1.50 # keep comment\n",
        "  Port=2200\n",
        "  User deploy # original user\n",
        "  ControlMaster auto # untouched unknown\n",
        "\n",
        "Host db-prod\n",
        "  HostName 10.0.2.50\n",
    );
    assert_eq!(serialized, expected);
    assert_eq!(serialized.matches("Port").count(), 1);
}

#[test]
fn validate_rejects_dash_alias_control_chars_and_bad_port() {
    let mut doc = SshConfigDoc::parse("");

    // Dash-prefixed Host alias (argument injection defense)
    let dash_draft = HostDraft {
        patterns: vec!["-oProxyCommand=id".to_owned()],
        hostname: Some("10.0.0.1".to_owned()),
        ..Default::default()
    };
    let errs = doc
        .upsert_host(None, &dash_draft)
        .expect_err("dash alias must be rejected");
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::InvalidAlias(_)))
    );

    // Control characters (\n and \0) in directive values
    let newline_draft = HostDraft {
        patterns: vec!["web-1".to_owned()],
        hostname: Some("10.0.0.1\nProxyCommand id".to_owned()),
        user: Some("alice\0bob".to_owned()),
        ..Default::default()
    };
    let errs = doc
        .upsert_host(None, &newline_draft)
        .expect_err("control chars must be rejected");
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::ControlCharInField("HostName")))
    );
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::ControlCharInField("User")))
    );

    // Port 0 and Port 65536
    let port_zero = HostDraft {
        patterns: vec!["web-1".to_owned()],
        port: Some(0),
        ..Default::default()
    };
    let errs = doc
        .upsert_host(None, &port_zero)
        .expect_err("port 0 must be rejected");
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::InvalidPort(_)))
    );

    assert!(matches!(
        parse_and_validate_port("0"),
        Err(ValidationError::InvalidPort(_))
    ));
    assert!(matches!(
        parse_and_validate_port("65536"),
        Err(ValidationError::InvalidPort(_))
    ));
    assert_eq!(parse_and_validate_port("2222"), Ok(2222));

    let port_65536_custom = HostDraft {
        patterns: vec!["web-1".to_owned()],
        custom_directives: vec![("Port".to_owned(), "65536".to_owned())],
        ..Default::default()
    };
    let errs = doc
        .upsert_host(None, &port_65536_custom)
        .expect_err("Port in custom directives must be rejected");
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::ReservedDirectiveKey(k) if k == "Port"))
    );

    // Forwarding syntax validation
    let bad_forwards = HostDraft {
        patterns: vec!["web-1".to_owned()],
        local_forwards: vec![ForwardRule {
            bind_and_target: "not-a-forward".to_owned(),
        }],
        remote_forwards: vec![ForwardRule {
            bind_and_target: "9000 127.0.0.1:99999".to_owned(),
        }],
        dynamic_forwards: vec![ForwardRule {
            bind_and_target: "0".to_owned(),
        }],
        ..Default::default()
    };
    let errs = doc
        .upsert_host(None, &bad_forwards)
        .expect_err("invalid forwarding rules must be rejected");
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::InvalidForwardRule("LocalForward")))
    );
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::InvalidForwardRule("RemoteForward")))
    );
    assert!(
        errs.iter()
            .any(|e| matches!(e, ValidationError::InvalidForwardRule("DynamicForward")))
    );
}

#[test]
fn duplicate_aliases_detected() {
    let raw = concat!(
        "Host prod\n",
        "  HostName 10.0.0.1\n",
        "\n",
        "Host staging shared\n",
        "  HostName 10.0.0.2\n",
        "\n",
        "Host prod shared\n",
        "  HostName 10.0.0.3\n",
    );
    let doc = SshConfigDoc::parse(raw);
    assert_eq!(
        doc.duplicate_aliases(),
        vec!["prod".to_owned(), "shared".to_owned()]
    );
}

#[test]
fn store_detects_external_modification_and_rotates_20_backups() {
    let root = unique_temp_dir("ssh-config-core-store");
    let ssh_dir = root.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create ssh dir");
    let config_path = ssh_dir.join("config");
    fs::write(&config_path, "Host alpha\n  HostName 10.0.0.1\n").expect("seed config");

    let mut loaded = SshConfigStore::load(&config_path).expect("load config");

    // External modification triggers ExternalConflict when force_overwrite == false
    fs::write(&config_path, "Host external\n  HostName 10.0.0.99\n")
        .expect("external modification");
    let outcome = SshConfigStore::save_atomic(&mut loaded, false).expect("check conflict");
    assert!(matches!(outcome, SaveOutcome::ExternalConflict { .. }));

    // Save 25 times with force_overwrite = true
    for i in 0..25u16 {
        let mut draft = loaded.doc.hosts()[0].draft.clone();
        draft.port = Some(2200 + i);
        loaded.doc.upsert_host(Some(0), &draft).expect("edit port");
        let saved = SshConfigStore::save_atomic(&mut loaded, true).expect("force save");
        assert!(matches!(
            saved,
            SaveOutcome::Saved {
                backup_path: Some(_)
            }
        ));
    }

    let backups_dir = ssh_dir.join(".connmgr-backups");
    let backups = SshConfigStore::list_backups(&config_path).expect("list backups");
    assert_eq!(backups.len(), 20, "must retain at most 20 backups");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&backups_dir)
            .expect("backup dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "backup dir must be 0700");

        let cfg_mode = fs::metadata(&config_path)
            .expect("config metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode, 0o600, "config file must be 0600");

        for entry in &backups {
            let file_mode = fs::metadata(&entry.path)
                .expect("backup file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "backup file must be 0600");
        }
    }

    // Verify restore_backup restores older content
    let oldest = backups.last().expect("at least one backup");
    let expected_restored = fs::read_to_string(&oldest.path).expect("read backup");
    SshConfigStore::restore_backup(&config_path, &oldest.path).expect("restore backup");
    let actual_restored = fs::read_to_string(&config_path).expect("read restored");
    assert_eq!(actual_restored, expected_restored);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn store_initial_creation_handles_missing_ssh_dir_and_external_create_conflict() {
    let root = unique_temp_dir("ssh-config-core-init");
    let config_path = root.join(".ssh").join("config");

    let mut loaded = SshConfigStore::load(&config_path).expect("load missing config");
    assert!(loaded.loaded_mtime.is_none());
    assert!(loaded.doc.hosts().is_empty());

    let draft = HostDraft {
        patterns: vec!["first".to_owned()],
        hostname: Some("10.0.0.10".to_owned()),
        ..Default::default()
    };
    loaded.doc.upsert_host(None, &draft).expect("add host");

    // Initial save creates .ssh (0700) and config (0600) with no backup
    let outcome = SshConfigStore::save_atomic(&mut loaded, false).expect("initial save");
    assert_eq!(outcome, SaveOutcome::Saved { backup_path: None });
    assert!(config_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ssh_mode = fs::metadata(root.join(".ssh"))
            .expect("ssh dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ssh_mode, 0o700);
        let cfg_mode = fs::metadata(&config_path)
            .expect("config metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode, 0o600);
    }

    // If another config wasn't present at load time, but gets created externally before save:
    let config_path_2 = root.join(".ssh").join("config2");
    let mut loaded_2 = SshConfigStore::load(&config_path_2).expect("load missing config2");
    loaded_2
        .doc
        .upsert_host(None, &draft)
        .expect("add host to config2");
    fs::write(&config_path_2, "").expect("externally create empty config2");
    let conflict = SshConfigStore::save_atomic(&mut loaded_2, false).expect("check conflict");
    assert!(matches!(conflict, SaveOutcome::ExternalConflict { .. }));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn delete_host_and_wildcard_detection_work_cleanly() {
    let raw = concat!(
        "# Header\n",
        "Host first\n",
        "  HostName 10.0.0.1\n",
        "\n",
        "# Keep comment above wildcard\n",
        "Host *\n",
        "  ServerAliveInterval 60\n",
        "  Compression yes\n",
    );

    let mut doc = SshConfigDoc::parse(raw);
    let hosts = doc.hosts();
    assert_eq!(hosts.len(), 2);
    assert!(!hosts[0].is_wildcard);
    assert!(hosts[1].is_wildcard);
    assert_eq!(hosts[1].draft.server_alive_interval, Some(60));
    assert_eq!(hosts[1].draft.compression, Some(true));

    doc.delete_host(0).expect("delete first host");
    let remaining = doc.hosts();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].primary_alias, "*");
    assert!(doc.serialize().contains("# Keep comment above wildcard"));
    assert!(!doc.serialize().contains("Host first"));
}

#[test]
fn custom_directives_and_multi_forwards_update_without_corrupting_trivia() {
    let raw = concat!(
        "Host jump\n",
        "  HostName 10.0.0.5\n",
        "  ControlMaster auto # master\n",
        "  ControlPersist 10m # persist\n",
        "  IdentityFile \"~/.ssh/my key\"\n",
        "  LocalForward [::1]:8080 [::1]:80\n",
        "  DynamicForward 127.0.0.1:1080",
    );

    let mut doc = SshConfigDoc::parse(raw);
    assert_eq!(doc.serialize(), raw);

    let mut draft = doc.hosts()[0].draft.clone();
    assert_eq!(draft.identity_files, vec!["~/.ssh/my key".to_owned()]);
    // Remove ControlMaster while keeping ControlPersist untouched
    draft.custom_directives.remove(0);
    draft
        .custom_directives
        .push(("SendEnv".to_owned(), "LANG".to_owned()));
    draft.remote_forwards.push(ForwardRule {
        bind_and_target: "9000 127.0.0.1:3000".to_owned(),
    });

    doc.upsert_host(Some(0), &draft)
        .expect("valid edit with IPv6 forward and quoted key");
    let out = doc.serialize();
    assert!(!out.contains("ControlMaster"));
    assert!(out.contains("ControlPersist 10m # persist\n"));
    assert!(out.contains("SendEnv LANG\n"));
    assert!(out.contains("IdentityFile \"~/.ssh/my key\"\n"));
    assert!(out.contains("RemoteForward 9000 127.0.0.1:3000\n"));
}

#[test]
fn store_default_path_and_external_delete_conflict() {
    let default_path = SshConfigStore::default_path().expect("default_path");
    assert_eq!(
        default_path.file_name().and_then(|n| n.to_str()),
        Some("config")
    );
    assert_eq!(
        default_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str()),
        Some(".ssh")
    );

    let root = unique_temp_dir("ssh-config-core-ext-del");
    let config_path = root.join(".ssh").join("config");
    fs::create_dir_all(config_path.parent().expect("parent")).expect("mkdir");
    fs::write(&config_path, "Host temp\n  HostName 127.0.0.1\n").expect("seed");

    let mut loaded = SshConfigStore::load(&config_path).expect("load");
    fs::remove_file(&config_path).expect("external delete");

    let conflict = SshConfigStore::save_atomic(&mut loaded, false).expect("check conflict");
    assert!(matches!(conflict, SaveOutcome::ExternalConflict { .. }));

    let forced = SshConfigStore::save_atomic(&mut loaded, true).expect("force recreate");
    assert_eq!(forced, SaveOutcome::Saved { backup_path: None });
    assert!(config_path.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn include_after_host_block_survives_delete_and_stays_after_new_directives() {
    // Unindented Include immediately after a Host block (with and without blank line)
    let raw = concat!(
        "Host prod\n",
        "  HostName 10.0.0.1\n",
        "\n",
        "Include conf.d/*.conf\n",
        "Host staging\n",
        "  HostName 10.0.0.2\n",
        "Include trailing.conf\n",
    );

    let mut doc = SshConfigDoc::parse(raw);
    assert_eq!(doc.serialize(), raw);
    assert_eq!(doc.hosts().len(), 2);

    // Adding a directive to `prod` places it before `Include conf.d/*.conf`
    let mut prod_draft = doc.hosts()[0].draft.clone();
    prod_draft.port = Some(2222);
    doc.upsert_host(Some(0), &prod_draft)
        .expect("edit prod host");
    let updated = doc.serialize();
    let expected_after_edit = concat!(
        "Host prod\n",
        "  HostName 10.0.0.1\n",
        "  Port 2222\n",
        "\n",
        "Include conf.d/*.conf\n",
        "Host staging\n",
        "  HostName 10.0.0.2\n",
        "Include trailing.conf\n",
    );
    assert_eq!(updated, expected_after_edit);

    // Deleting both Host blocks must leave both Include lines intact
    doc.delete_host(0).expect("delete prod");
    doc.delete_host(0).expect("delete staging");
    let after_deletes = doc.serialize();
    assert!(after_deletes.contains("Include conf.d/*.conf\n"));
    assert!(after_deletes.contains("Include trailing.conf\n"));
    assert!(!after_deletes.contains("Host prod"));
    assert!(!after_deletes.contains("Host staging"));

    // Indented Include inside a Host block stays after newly inserted directives
    let scoped_raw = concat!(
        "Host app\n",
        "  HostName 10.0.0.5\n",
        "  Include app.d/*.conf\n",
    );
    let mut scoped_doc = SshConfigDoc::parse(scoped_raw);
    let mut app_draft = scoped_doc.hosts()[0].draft.clone();
    app_draft.user = Some("deploy".to_owned());
    app_draft.identity_files.push("~/.ssh/id_app".to_owned());
    scoped_doc
        .upsert_host(Some(0), &app_draft)
        .expect("edit app host");
    let scoped_out = scoped_doc.serialize();
    let expected_scoped = concat!(
        "Host app\n",
        "  HostName 10.0.0.5\n",
        "  User deploy\n",
        "  IdentityFile ~/.ssh/id_app\n",
        "  Include app.d/*.conf\n",
    );
    assert_eq!(scoped_out, expected_scoped);
}

#[test]
fn validate_rejects_reserved_and_typed_keys_in_custom_directives() {
    let mut doc = SshConfigDoc::parse("");
    let reserved_keys = [
        "Host",
        "host",
        "Match",
        "Include",
        "HostName",
        "User",
        "Port",
        "IdentityFile",
        "IdentitiesOnly",
        "ProxyJump",
        "ProxyCommand",
        "ForwardAgent",
        "ServerAliveInterval",
        "ServerAliveCountMax",
        "ConnectTimeout",
        "Compression",
        "LocalForward",
        "RemoteForward",
        "DynamicForward",
    ];

    for key in reserved_keys {
        let draft = HostDraft {
            patterns: vec!["web-1".to_owned()],
            custom_directives: vec![(key.to_owned(), "value".to_owned())],
            ..Default::default()
        };
        let errs = doc
            .upsert_host(None, &draft)
            .expect_err(&format!("expected rejection for reserved key '{key}'"));
        assert!(
            errs.iter()
                .any(|e| matches!(e, ValidationError::ReservedDirectiveKey(k) if k == key)),
            "expected ReservedDirectiveKey('{key}'), got {errs:?}"
        );
    }

    // Specifically verify Host option injection via custom_directives is rejected
    let injection_draft = HostDraft {
        patterns: vec!["web-1".to_owned()],
        custom_directives: vec![("Host".to_owned(), "-oProxyCommand=id".to_owned())],
        ..Default::default()
    };
    assert!(doc.upsert_host(None, &injection_draft).is_err());
}

#[test]
fn validate_rejects_empty_typed_fields_and_embedded_quotes() {
    let mut doc = SshConfigDoc::parse("");

    for empty_val in ["", "   ", "\t "] {
        let empty_hostname = HostDraft {
            patterns: vec!["web-1".to_owned()],
            hostname: Some(empty_val.to_owned()),
            ..Default::default()
        };
        assert!(
            doc.upsert_host(None, &empty_hostname).is_err(),
            "empty HostName {empty_val:?} must be rejected"
        );

        let empty_user = HostDraft {
            patterns: vec!["web-1".to_owned()],
            user: Some(empty_val.to_owned()),
            ..Default::default()
        };
        assert!(
            doc.upsert_host(None, &empty_user).is_err(),
            "empty User {empty_val:?} must be rejected"
        );

        let empty_pj = HostDraft {
            patterns: vec!["web-1".to_owned()],
            proxy_jump: Some(empty_val.to_owned()),
            ..Default::default()
        };
        assert!(
            doc.upsert_host(None, &empty_pj).is_err(),
            "empty ProxyJump {empty_val:?} must be rejected"
        );

        let empty_pc = HostDraft {
            patterns: vec!["web-1".to_owned()],
            proxy_command: Some(empty_val.to_owned()),
            ..Default::default()
        };
        assert!(
            doc.upsert_host(None, &empty_pc).is_err(),
            "empty ProxyCommand {empty_val:?} must be rejected"
        );

        let empty_id = HostDraft {
            patterns: vec!["web-1".to_owned()],
            identity_files: vec![empty_val.to_owned()],
            ..Default::default()
        };
        assert!(
            doc.upsert_host(None, &empty_id).is_err(),
            "empty IdentityFile {empty_val:?} must be rejected"
        );
    }

    // Embedded double quotes break quote_if_whitespace framing in CST serialization.
    let quote_host = HostDraft {
        patterns: vec!["web\"bad".to_owned()],
        ..Default::default()
    };
    assert!(doc.upsert_host(None, &quote_host).is_err());

    let quote_hostname = HostDraft {
        patterns: vec!["web-1".to_owned()],
        hostname: Some("10.0.0.1\" -oProxyCommand=id".to_owned()),
        ..Default::default()
    };
    assert!(doc.upsert_host(None, &quote_hostname).is_err());

    let quote_user = HostDraft {
        patterns: vec!["web-1".to_owned()],
        user: Some("alice\"bob".to_owned()),
        ..Default::default()
    };
    assert!(doc.upsert_host(None, &quote_user).is_err());

    let quote_pj = HostDraft {
        patterns: vec!["web-1".to_owned()],
        proxy_jump: Some("jump\"host".to_owned()),
        ..Default::default()
    };
    assert!(doc.upsert_host(None, &quote_pj).is_err());

    let quote_id = HostDraft {
        patterns: vec!["web-1".to_owned()],
        identity_files: vec!["~/.ssh/my\"key".to_owned()],
        ..Default::default()
    };
    assert!(doc.upsert_host(None, &quote_id).is_err());
}
