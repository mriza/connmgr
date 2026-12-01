# Security Audit Report — `connmgr` Workspace

## 1. Audit Scope, Profile, and Execution Boundary

- **Run Profile:** `standard` (source-first 6-stage `cloudflare/security-audit-skill` workflow, executed single-agent without subagent dispatch per task boundary).
- **Reviewed Scope:** `crates/vault-core`, `crates/askpass-core`, `crates/ssh-keys-core`, `crates/ssh-config-core`, `crates/terminal-launcher`, and `crates/app-ui` (plus obvious-things/i18n hygiene check on `crates/i18n-core` and `crates/design-tokens`).
- **Source Baseline:** Commit `5311703a756c95dd8043805d2f80e8c0daf33c0a` (clean worktree before remediation; remediated and verified in follow-up commit).
- **Execution Policy:** `sandboxed-source-and-local-only` — all builds, unit tests, integration tests, and GUI smoke launches ran offline (`--offline --locked`) against local temporary directories and dummy secrets/principals only.
- **Prior Run History:** No prior `coverage-ledger.json` or `findings.json` existed for this repository (`prior_run_paths: []`).
- **Platform & Validation Limits:** Local toolchain (`rustup target list --installed`) provides `x86_64-unknown-linux-gnu` and Android targets only; no Windows (`pc-windows-*`) or macOS (`apple-darwin`) cross-targets are installed locally. All `#[cfg(windows)]` code paths were inspected in source and patched defensively, and remain in `NEEDS VALIDATION` until compiled and tested on a Windows host/CI runner.

## 2. Security Posture Summary

`connmgr` implements strong core security primitives: Argon2id (`m >= 64 MiB`, `t >= 3`, `p >= 1`) + XChaCha20-Poly1305 AEAD with full 78-byte header AAD binding (`vault-core`), `SO_PEERCRED`/`getpeereid` Unix socket peer authentication with `0700`/`0600` directory/socket permissions (`askpass-core`), lossless CST preservation with `--` separator against SSH option injection (`ssh-config-core`, `connmgr-helper`), and shell-free `Command::new` terminal spawning (`terminal-launcher`).

The audit identified **8 confirmed** local findings (**7 Medium**, **1 Low**) and **3 Windows-only `needs_validation` items**. All **8 confirmed** findings were reproduced via failing TDD tests and remediated with passing regression tests (`Status: Fixed`), and all **3 Windows-only** items received defensive source patches awaiting Windows CI verification. **Zero unresolved Critical or High findings remain.**

## 3. Confirmed Findings (All Remediated — `Fixed`)

| ID | Severity | Title | Affected Boundary | Observed Pre-Fix Result | Status & Verification |
|---|---|---|---|---|---|
| `CONNMGR-ASKPASS-001` | Medium | Unbounded substring matching for `otp`/`2fa` misclassifies host passwords as unmasked OTP | `askpass-core` prompt classifier -> GUI `prompt_modal` masking | `"rootpw@host's password:"` classified as `PromptClass::Otp` (unmasked, skips vault) | **Fixed** (`prompt_classifier_uses_word_boundaries_for_otp_and_2fa` passes) |
| `CONNMGR-VAULT-001` | Medium | `VaultStore::initialize` follows broken symlinks and overwrites via non-exclusive `rename` | `vault-core` initialization filesystem boundary | Dangling symlink at `vault.cmv` overwritten instead of returning `AlreadyExists` | **Fixed** (`initialize_rejects_broken_symlink_without_overwriting` passes) |
| `CONNMGR-VAULT-002` | Medium | Incomplete zeroization of `VaultPayload`/`VaultSession` map keys and reallocated JSON buffers | `vault-core` memory lifecycle | Map keys not zeroized on `Drop`; `serde_json::to_vec` grows dynamically | **Fixed** (`SecretMapKey`, `VaultPayload::drop` key zeroize, pre-sized `Zeroizing<Vec<u8>>`; `serialize_and_drain_zeroize_keys_and_values` passes) |
| `CONNMGR-SSHKEYS-001` | Medium | `validate_key_filename` allows overwriting reserved `.ssh` files (`config`, `authorized_keys`, `known_hosts`, `*.pub`) | `ssh-keys-core` key generation boundary | Generating `"config"` with `overwrite=true` wrote private key PEM to `~/.ssh/config` | **Fixed** (`generate_rejects_reserved_ssh_filenames` passes) |
| `CONNMGR-SSHKEYS-002` | Medium | `SshKeyManager::generate` skips private key rollback on `.pub` failure when `overwrite=true` | `ssh-keys-core` keypair write atomicity | Failed `.pub` write left previous private key permanently overwritten | **Fixed** (`generate_rolls_back_private_key_on_overwrite_pub_failure` passes) |
| `CONNMGR-SSHCFG-001` | Medium | `validate_host_draft` permits empty/whitespace-only typed fields and embedded `"` quote breakout | `ssh-config-core` CST serialization boundary | Empty `HostName` and `"10.0.0.1\" -oProxyCommand=id"` accepted into `~/.ssh/config` | **Fixed** (`validate_rejects_empty_typed_fields_and_embedded_quotes` passes) |
| `CONNMGR-APPUI-001` | Medium | Vault lock drains `prompt_rx` before joining IPC threads and `poll_ipc` queues prompts while locked | `app-ui` vault-lock / IPC isolation boundary | `poll_ipc` queued `InteractivePromptRequest` into `pending_prompts` while locked | **Fixed** (`locked_vault_cancels_late_prompt_rx_and_restore_error_clears_pending_modal` passes) |
| `CONNMGR-TERM-001` | Low | Two-pass `.replace` in `TerminalConfig::Custom` re-substitutes `{session_id}` inside `{exe}` path | `terminal-launcher` custom template expansion | Helper path `/opt/{session_id}/connmgr-helper` became `/opt/<sid>/connmgr-helper` | **Fixed** (`custom_terminal_expands_placeholders_in_single_pass` passes) |

### Summary of Confirmed Findings & Fixes

- **`CONNMGR-ASKPASS-001` (Medium — Fixed):** `crates/askpass-core/src/lib.rs` (`classify_ssh_prompt`) -> `crates/app-ui/src/views/prompt_modal.rs`. Substring matching for `"otp"` and `"2fa"` without word boundaries caused prompts like `"rootpw@host's password:"` to bypass vault auto-fill and disable password masking in the GUI modal. Fixed by evaluating `"'s password:"` host prompts prior to `Otp` and matching `"otp"` / `"2fa"` strictly via ASCII/Unicode word boundaries (`contains_ascii_word`).
- **`CONNMGR-VAULT-001` (Medium — Fixed):** `crates/vault-core/src/session.rs` (`VaultStore::initialize`). `path.exists()` returned `false` for broken symlinks and `write_atomic_private_file` used `fs::rename`, overwriting dangling symlinks or racing files. Fixed by checking `fs::symlink_metadata(path).is_ok()` and using exclusive creation (`write_exclusive_private_file` via `hard_link` + `create_new` fallback).
- **`CONNMGR-VAULT-002` (Medium — Fixed):** `crates/vault-core/src/session.rs` (`VaultPayload`, `VaultSession`, `write_encrypted_session`) & `crates/vault-core/tests/vault_tests.rs`. Map keys (`SecretMapKey` wrapping `Zeroizing<String>`) and `VaultPayload::drop` keys are now zeroized on drop/remove/rename, and JSON serialization writes via `serde_json::to_writer` into a pre-sized `Zeroizing<Vec<u8>>` buffer. Also tightened the flipped-AAD assertion in `vault_tests.rs` to require `Err(VaultError::WrongPassword)`.
- **`CONNMGR-SSHKEYS-001` (Medium — Fixed):** `crates/ssh-keys-core/src/lib.rs` (`validate_key_filename`). Case-insensitive rejection added for `config`, `known_hosts`, `known_hosts.old`, `authorized_keys`, `authorized_keys2`, `environment`, `rc`, `.ds_store`, `thumbs.db`, `.connmgr-backups`, `*.pub`, `*.bak`, and `*.connmgr.tmp.*`.
- **`CONNMGR-SSHKEYS-002` (Medium — Fixed):** `crates/ssh-keys-core/src/lib.rs` (`SshKeyManager::generate`). Snapshots pre-existing regular private key bytes into `SecretBox<Vec<u8>>` when `overwrite == true` and restores (or removes if newly created) `private_path` whenever `write_public_key_atomically` fails.
- **`CONNMGR-SSHCFG-001` (Medium — Fixed):** `crates/ssh-config-core/src/validate.rs` (`validate_host_draft`). Added `ValidationError::EmptyFieldValue` for `HostName`, `User`, `ProxyJump`, `ProxyCommand`, and `IdentityFile`, and `ValidationError::InvalidQuoteInField` (plus `InvalidAlias`) rejecting embedded `"` in `Host`, `HostName`, `User`, `ProxyJump`, and `IdentityFile`.
- **`CONNMGR-APPUI-001` (Medium — Fixed):** `crates/app-ui/src/state.rs` (`lock_with_notice`, `poll_ipc`). Reordered `lock_with_notice` to shut down and join `active_sessions.clear()` before draining `prompt_rx`, and updated `poll_ipc` to cancel and discard any pending/incoming prompts when `!self.is_unlocked()`.
- **`CONNMGR-TERM-001` (Low — Fixed):** `crates/terminal-launcher/src/lib.rs` (`build_command_with_env`). Replaced two-pass `.replace` with single-pass left-to-right `expand_custom_arg`.

## 4. Needs Validation (Platform-Blocked Items — No Severity Assigned)

All three items below reside in `#[cfg(windows)]` code blocks. Defensive source patches have been applied, and they are tracked here without severity because no Windows toolchain or OS runtime is available on the Linux audit host to compile or execute them. See [NEEDS-VALIDATION.md](file:///home/mriza/Projects/Connection Manager/.worktrees/connmgr-v1/docs/security-audit/NEEDS-VALIDATION.md) for full details.

| ID | Title | Repository Trace | Blocker | Bounded Local / CI Validation Step | Safe Owner-Observed Check |
|---|---|---|---|---|---|
| `CONNMGR-ASKPASS-WIN-001` | Windows named pipe client connect lacked pipe server owner SID verification | `crates/askpass-core/src/bin/connmgr-helper.rs:80` -> `crates/askpass-core/src/ipc.rs:508` | Windows target & OS runtime absent on Linux host | Compile and run `cargo test -p askpass-core` on Windows CI verifying `verify_pipe_owner_sid` + `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` | Confirm pipe server owner SID matches client user SID during `connmgr-helper` launch |
| `CONNMGR-ASKPASS-WIN-002` | Windows named pipe acceptor exited on transient `ERROR_NO_DATA` disconnect | `crates/askpass-core/src/ipc.rs:739` -> `crates/askpass-core/src/ipc.rs:788` | Windows target & OS runtime absent on Linux host | Run a Windows test connecting and immediately closing the pipe before sending a frame, then verifying a subsequent valid client succeeds | Observe long-lived SSH session askpass listener remains active after transient client disconnect |
| `CONNMGR-SSHCFG-WIN-001` | Unaligned `TOKEN_USER` pointer cast in Windows `set_windows_owner_only_acl` | `crates/ssh-config-core/src/store.rs:531` -> `crates/ssh-config-core/src/store.rs:545` | Windows target & OS runtime absent on Linux host | Compile and run `cargo test -p ssh-config-core` on Windows CI after `Vec<u64>` + `ptr::read_unaligned` patch | Verify owner-only DACL creation succeeds cleanly on Windows `~/.ssh/config` and `.connmgr-backups` |

## 5. Hardening Notes and Positive Source Patterns

### Applied Hardening Improvements
- **`app-ui` Settings & Modal Lifecycle (`CONNMGR-APPUI-002` hardening):**
  - `crates/app-ui/src/state.rs`: `restore_backup` now clears `self.settings_modal.pending_restore_backup = None` on `Err`, preventing the confirmation modal from staying stuck open and hiding the error banner.
  - `crates/app-ui/src/views/settings_modal.rs`: Clicking `OK` (`AntModalResult::Confirmed`) when `TerminalConfig::Custom` is active flushes `state.apply_custom_terminal()` so edited executable/args are persisted.
  - `crates/app-ui/src/settings.rs`: `AppSettings::save_to_path` now uses `create_new(true)` with an `AtomicU64` sequence counter and `0o700` parent directory creation on Unix.
- **`askpass-core` Constant-Time Comparison:** Added `std::hint::black_box` to `constant_time_eq` in `crates/askpass-core/src/lib.rs` for parity with `vault-core/src/crypto.rs`.
- **Style Hygiene Gate:** Verified `crates/app-ui/tests/style_hygiene.rs` passes with zero inline style violations across `src/views/**` and `src/components/**`.

### Observed Positive Security Patterns
- Shell-free subprocess invocation across `askpass-core` (`Command::new` with `--` before destination) and `terminal-launcher` (direct `argv` arrays, AppleScript `on run argv` parameterization).
- Single-try vault password/passphrase consumption in `AskpassServer::handle_connection` with `Zeroizing` IPC frame serialization/deserialization buffers.
- Cryptographic KDF floor enforcement (`MIN_M_COST_KIB = 65536`, `MIN_T_COST = 3`, `MIN_P_COST = 1`) and upper bounds (`MAX_M_COST_KIB = 1 GiB`, `MAX_T_COST = 1000`, `MAX_P_COST = 64`) in `vault-core`.

## 6. Coverage Summary

- **Coverage Ledger Validation:** `validate-coverage-ledger.cjs` passed (`13` coverage units valid); `validate-findings.cjs` passed (`11` schema-valid records: `8` confirmed pre-remediation, `3` Windows-only `needs_validation`).
- **Disposition Breakdown:** `3` units closed cleanly as `covered`, `10` units produced candidates (`8` confirmed & remediated to **Fixed**, `2` Windows IPC/store units carrying the `3` `needs_validation` records), `0` `blocked`, `0` `deferred`.
- **Unresolved Critical/High Findings:** **0**.
