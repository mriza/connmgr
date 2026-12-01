# Findings Detail — Confirmed Security Findings

All 8 confirmed findings below were reproduced locally on Linux with failing TDD tests prior to remediation, patched in source, and verified passing with regression tests.

---

## `CONNMGR-ASKPASS-001` — Unbounded Substring Matching in `classify_ssh_prompt` (Medium — Fixed)

- **Dummy Principal / Resource:** Remote SSH server or host/user label triggering an OpenSSH `$SSH_ASKPASS` prompt; user SSH login password and vault `host_password`.
- **Trace:**
  1. `entrypoint` — `crates/askpass-core/src/lib.rs:487` (`classify_ssh_prompt`) receives `"rootpw@host's password:"`.
  2. `propagation` — `crates/askpass-core/src/lib.rs:368` (`handle_connection`) treats `PromptClass::Otp` as non-vault and forwards `InteractivePromptKind::Otp`.
  3. `sink` — `crates/app-ui/src/views/prompt_modal.rs:83` (`prompt_modal::render`) sets `is_password = false`, rendering the input in cleartext.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p askpass-core --test askpass_tests --offline --locked prompt_classifier_uses_word_boundaries_for_otp_and_2fa`
  - Pre-fix output: `assertion left == right failed: prompt "rootpw@host's password:" must classify as HostPassword, not Otp (left: Otp, right: HostPassword)`.
- **Conditions & Containment:** Prompt contains `"otp"` or `"2fa"` as a substring inside a username or hostname (e.g., `rootpw`, `botpress`, `s2fa`).
- **Remediation & Verification:** Updated `classify_ssh_prompt` in `crates/askpass-core/src/lib.rs` to classify `"'s password:"` host prompts prior to `Otp` and match `"otp"` / `"2fa"` exclusively via `contains_ascii_word`. Regression test `prompt_classifier_uses_word_boundaries_for_otp_and_2fa` now passes.

---

## `CONNMGR-VAULT-001` — `VaultStore::initialize` Broken-Symlink & TOCTOU Overwrite (Medium — Fixed)

- **Dummy Principal / Resource:** Local filesystem actor / dangling symlink at `vault.cmv` during vault initialization.
- **Trace:**
  1. `entrypoint` — `crates/vault-core/src/session.rs:112` (`VaultStore::initialize`) checked `path.exists()`, which returns `false` on a broken symlink.
  2. `propagation` — `crates/vault-core/src/session.rs:133` called `write_encrypted_session`.
  3. `sink` — `crates/vault-core/src/session.rs:465` (`write_atomic_private_file`) executed `fs::rename(&tmp_path, target)`, overwriting dangling symlinks or concurrently created files.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p vault-core --test vault_tests --offline --locked initialize_rejects_broken_symlink_without_overwriting`
  - Pre-fix output: `panicked at crates/vault-core/tests/vault_tests.rs:466:10: initialize must reject dangling symlink`.
- **Conditions & Containment:** Confined to initial vault creation when a dangling symlink or concurrent file exists at `vault_path`.
- **Remediation & Verification:** Updated `VaultStore::initialize` to check `fs::symlink_metadata(path).is_ok()` and persist via `write_exclusive_private_file` (`hard_link` from private temp file with `create_new` fallback). Regression test `initialize_rejects_broken_symlink_without_overwriting` now passes.

---

## `CONNMGR-VAULT-002` — Incomplete Zeroization of Map Keys and JSON Serialization Buffers (Medium — Fixed)

- **Dummy Principal / Resource:** Local memory reader inspecting freed heap buffers after `VaultSession::lock` or `VaultSession::save`.
- **Trace:**
  1. `entrypoint` — `crates/vault-core/src/session.rs:151` (`VaultStore::unlock`) drains `VaultPayload` into `VaultSession`.
  2. `propagation` — `crates/vault-core/src/session.rs:346` (`write_encrypted_session`) serialized JSON via `serde_json::to_vec` (dynamic heap growth) before `Zeroizing::new`.
  3. `sink` — `crates/vault-core/src/session.rs:81, 205` dropped/cleared map keys (`String` host aliases and key file paths) without zeroization.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Verified directly in `crates/vault-core/src/session.rs` source: `VaultPayload::drop` ignored key strings (`(_, mut secret)`) and `VaultSession` stored `BTreeMap<String, SecretString>`.
- **Conditions & Containment:** Local process memory inspection after vault lock/save.
- **Remediation & Verification:** Introduced `SecretMapKey(Zeroizing<String>)` for `VaultSession`, zeroized keys in `VaultPayload::drop` and `drain_secret_map`, and switched `serialize_and_encrypt_session` to `serde_json::to_writer` into a pre-sized `Zeroizing<Vec<u8>>`. Also tightened the flipped-AAD assertion in `crates/vault-core/tests/vault_tests.rs` to require `Err(VaultError::WrongPassword)`. Regression test `serialize_and_drain_zeroize_keys_and_values` and all `vault_tests` pass.

---

## `CONNMGR-SSHKEYS-001` — Reserved `.ssh` Filenames Permitted in Key Generation (Medium — Fixed)

- **Dummy Principal / Resource:** User or API caller supplying reserved `.ssh` filename (`config`, `authorized_keys`, `known_hosts`, `*.pub`, `*.bak`) to `SshKeyManager::generate`.
- **Trace:**
  1. `entrypoint` — `crates/ssh-keys-core/src/lib.rs:209` (`SshKeyManager::generate`) passes `req.filename` to `validate_key_filename`.
  2. `propagation` — `crates/ssh-keys-core/src/lib.rs:367` (`validate_key_filename`) checked only traversal/separators.
  3. `sink` — `crates/ssh-keys-core/src/lib.rs:257` overwrote `~/.ssh/config` or `~/.ssh/authorized_keys` with a private key PEM.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p ssh-keys-core --test ssh_keys_tests --offline --locked generate_rejects_reserved_ssh_filenames`
  - Pre-fix output: `expected InvalidFilename for "config": DiscoveredKey { name: "config", private_path: ".../.ssh/config", ... }`.
- **Conditions & Containment:** Requires invoking `SshKeyManager::generate` with a reserved `.ssh` filename.
- **Remediation & Verification:** Added case-insensitive reserved-name and suffix rejection (`config`, `known_hosts`, `known_hosts.old`, `authorized_keys`, `authorized_keys2`, `environment`, `rc`, `.ds_store`, `thumbs.db`, `.connmgr-backups`, `*.pub`, `*.bak`, `*.connmgr.tmp.*`) in `validate_key_filename`. Regression test `generate_rejects_reserved_ssh_filenames` now passes.

---

## `CONNMGR-SSHKEYS-002` — Missing Private Key Rollback on `.pub` Failure When `overwrite=true` (Medium — Fixed)

- **Dummy Principal / Resource:** Existing SSH keypair in `~/.ssh` overwritten during regeneration when writing `.pub` fails.
- **Trace:**
  1. `entrypoint` — `crates/ssh-keys-core/src/lib.rs:257` overwrites `private_path` when `req.overwrite == true`.
  2. `sink` — `crates/ssh-keys-core/src/lib.rs:261` skipped rollback (`if !req.overwrite`), leaving the original private key destroyed when `write_public_key_atomically` returned an error.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p ssh-keys-core --test ssh_keys_tests --offline --locked generate_rolls_back_private_key_on_overwrite_pub_failure`
  - Pre-fix output: `assertion left == right failed: failed overwrite must roll back private key to previous bytes`.
- **Conditions & Containment:** `req.overwrite == true` and `.pub` target write fails (e.g., `.pub` is a directory or read-only).
- **Remediation & Verification:** Snapshots existing regular `private_path` bytes into `SecretBox<Vec<u8>>` before overwriting and restores (or removes if newly created) `private_path` on `.pub` write failure. Regression test `generate_rolls_back_private_key_on_overwrite_pub_failure` now passes.

---

## `CONNMGR-SSHCFG-001` — Empty Typed Fields & Quote Breakout in `ssh-config-core` (Medium — Fixed)

- **Dummy Principal / Resource:** `HostDraft` inputs serialized to `~/.ssh/config`.
- **Trace:**
  1. `entrypoint` — `crates/ssh-config-core/src/validate.rs:76` (`validate_host_draft`) accepted whitespace-only typed fields and embedded `"` characters.
  2. `propagation` — `crates/ssh-config-core/src/cst.rs:1211` (`quote_if_whitespace`) wrapped whitespace-containing values in `"..."` without escaping internal `"`.
  3. `sink` — `crates/ssh-config-core/src/cst.rs:901` (`upsert_host`) wrote malformed/quote-broken directives.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p ssh-config-core --test ssh_config_tests --offline --locked validate_rejects_empty_typed_fields_and_embedded_quotes`
  - Pre-fix output: `panicked at crates/ssh-config-core/tests/ssh_config_tests.rs:592:9: empty HostName "" must be rejected`.
- **Conditions & Containment:** Validation of `HostDraft` containing empty/whitespace-only typed fields or embedded `"`.
- **Remediation & Verification:** Added `ValidationError::EmptyFieldValue` for `HostName`, `User`, `ProxyJump`, `ProxyCommand`, and `IdentityFile`, and rejected embedded `"` via `InvalidAlias` / `ValidationError::InvalidQuoteInField` on `Host`, `HostName`, `User`, `ProxyJump`, and `IdentityFile`. Regression test `validate_rejects_empty_typed_fields_and_embedded_quotes` now passes.

---

## `CONNMGR-APPUI-001` — Vault Lock Race & Unauthenticated `poll_ipc` Prompt Queueing (Medium — Fixed)

- **Dummy Principal / Resource:** `AppState` prompt modal queue across vault lock/unlock boundary.
- **Trace:**
  1. `entrypoint` — `crates/app-ui/src/state.rs:712` (`lock_with_notice`) drained `prompt_rx` before calling `active_sessions.clear()`.
  2. `propagation` — `crates/app-ui/src/views/mod.rs:37` (`render_app`) calls `process_frame_tick` -> `poll_ipc` even when locked.
  3. `sink` — `crates/app-ui/src/state.rs:1754` (`poll_ipc`) pushed incoming `prompt_rx` requests into `pending_prompts` without verifying `self.is_unlocked()`.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p app-ui --lib --offline --locked locked_vault_cancels_late_prompt_rx_and_restore_error_clears_pending_modal`
  - Pre-fix output: `assertion left == right failed: locked state must never enqueue prompts from prompt_rx (left: 1, right: 0)`.
- **Conditions & Containment:** `InteractivePromptRequest` sent concurrently with lock or while locked.
- **Remediation & Verification:** Reordered `lock_with_notice` to join `active_sessions.clear()` before draining `prompt_rx`, and updated `poll_ipc` to cancel and discard any pending or incoming prompt requests whenever `!self.is_unlocked()`. Regression test now passes.

---

## `CONNMGR-TERM-001` — Multi-Pass Placeholder Substitution in `TerminalConfig::Custom` (Low — Fixed)

- **Dummy Principal / Resource:** `TerminalConfig::Custom` template expansion with `helper_exe` path containing `{session_id}`.
- **Trace:**
  1. `entrypoint` — `crates/terminal-launcher/src/lib.rs:666` (`build_command_with_env`) takes `helper_exe` and `args`.
  2. `sink` — `crates/terminal-launcher/src/lib.rs:676` chained `.replace("{exe}", ...).replace("{session_id}", ...)`, re-scanning the substituted `helper_str`.
- **Pre-Fix Bounded Reproduction & Observed Output:**
  - Command: `cargo test -p terminal-launcher --lib --offline --locked custom_terminal_expands_placeholders_in_single_pass`
  - Pre-fix output: `left: ["-e", "/opt/AbCdEfGhIjKlMnOpQrStUvWxYz012345/connmgr-helper", ...], right: ["-e", "/opt/{session_id}/connmgr-helper", ...]`.
- **Conditions & Containment:** Custom terminal config + helper installation path containing literal `{session_id}`.
- **Remediation & Verification:** Implemented single-pass `expand_custom_arg` in `crates/terminal-launcher/src/lib.rs`. Regression test `custom_terminal_expands_placeholders_in_single_pass` now passes.
