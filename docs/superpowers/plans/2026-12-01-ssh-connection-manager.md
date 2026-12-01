# SSH Connection Manager (`connmgr`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `connmgr`, a pure-Rust multiplatform (Linux, macOS, Windows) Ant Design-styled `egui`/`eframe` desktop GUI + `connmgr-helper` CLI trampoline that directly and losslessly edits `~/.ssh/config`, manages SSH keys in `~/.ssh/`, secures passwords/passphrases in a startup-locked hybrid encrypted vault (`Argon2id` + `XChaCha20-Poly1305` + optional OS Keyring), and launches external terminal SSH sessions with safe `SSH_ASKPASS` IPC and interactive GUI prompt fallback.

**Architecture:** A modular Cargo workspace separates core domain crates (`i18n-core`, `design-tokens`, `ssh-config-core`, `vault-core`, `ssh-keys-core`, `askpass-core` + `connmgr-helper`, `terminal-launcher`) from the `eframe`/`egui` presentation layer (`app-ui`). All visual styling flows strictly from externalized Ant Design JSON tokens (`assets/tokens/ant-design.{light,dark}.json`, extracted via `dembrandt`) through `crates/app-ui/src/theme/` and reusable `crates/app-ui/src/components/`, enforced by an automated style-hygiene test over `views/`.

**Tech Stack:** Pure Rust (edition 2024, `rustc` 1.97+), `eframe`/`egui`, `argon2`, `chacha20poly1305`, `zeroize`, `secrecy`, `keyring`, `ssh-key`, `dark-light`, `serde`/`serde_json`/`serde_yaml`/`toml`, `directories`, `sha2`, `rand`, `windows-sys` (Windows ACL/Named Pipe), plus project skills/tools (`obra/superpowers`, `DeadInternetStudios/100x-engineer-skill`, `cloudflare/security-audit-skill`, `dembrandt/dembrandt` + `dembrandt-skills`).

**Spec:** `docs/superpowers/specs/2026-12-01-ssh-connection-manager-design.md`

---

## Global Constraints

- Pure Rust runtime: zero Electron, Tauri, WebView, or bundled Node/Python runtime in shipped binaries.
- Multiplatform targets: Linux (Wayland & X11), macOS (Apple Silicon & Intel), Windows 10/11 (OpenSSH >= 8.4).
- Single source of truth for profiles: direct lossless editing of `~/.ssh/config` (`%USERPROFILE%\.ssh\config` on Windows); `Include` lines preserved verbatim untouched; no separate profile database.
- Full vault encryption with startup Master Password gate: all host aliases, key paths, passwords, and passphrases encrypted inside `CMVAULT1` (`Argon2id` `m_cost >= 65536` KiB, `t_cost >= 3`, `p_cost >= 1`, 32B salt, 24B nonce, `XChaCha20-Poly1305` with AAD header); no plaintext alias index in header; optional OS Keyring auto-unlock; default 15-minute auto-lock.
- Two workspace binaries: `connmgr` (GUI, `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`) and `connmgr-helper` (console-subsystem trampoline for `--launch-ssh <session_id>` and `$SSH_ASKPASS`), with two-stage IPC lifetime (30s pickup TTL / 5-minute auth session timeout) and interactive GUI modal fallback for non-vault prompts.
- Zero hardcoded/inline styling in `crates/app-ui/src/views/**/*.rs` — all styling flows from `assets/tokens/ant-design.{light,dark}.json` through `crates/app-ui/src/theme/` and `crates/app-ui/src/components/`, enforced by an automated workspace test.
- Translation files strictly at `locales/Default.yml` (English default/fallback) and `locales/id-id.yml` (Indonesian), with 100% key and placeholder parity tested automatically.
- Rolling backups in `~/.ssh/.connmgr-backups/` (`0700`/`0600` Unix, owner-only DACL Windows), retaining last 20 backups.
- Strict file permissions: private keys, `~/.ssh/config`, and vault files `0600` Unix / owner-only Windows DACL; `.pub` `0644`; `~/.ssh` `0700`.

---

## Review Focus

1. **CRLF, `=` directive separators, case-insensitive OpenSSH keywords, multi-pattern `Host` lines, and inline comments** in `~/.ssh/config` must round-trip byte-for-byte and update cleanly without duplicating directives or altering line endings — pinned in **Task 4** (`ssh-config-core`).
2. **Corrupted/truncated `vault.cmv`, tampered AAD header, or wrong Master Password** must return distinct non-panicking `VaultError::WrongPassword` vs `VaultError::CorruptedFormat`, never overwrite the file on failed unlock, and zero derived keys — pinned in **Task 5** (`vault-core`).
3. **Wrong stored password retry & interactive GUI prompt cancel** must never auto-replay a failed vault password a second time (avoiding fail2ban lockout), must fall back to the GUI modal, and canceling the modal must cleanly unblock `connmgr-helper` with non-zero exit without hanging `ssh` — pinned in **Task 7** (`askpass-core`).
4. **Non-key files (`known_hosts`, `authorized_keys`, binary garbage) and unsafe `0644` private keys** in `~/.ssh/` must not crash key discovery, must flag & fix `0644` -> `0600`, and key generation must refuse overwriting existing files unless `overwrite: true` — pinned in **Task 6** (`ssh-keys-core`).
5. **`Host` alias starting with `-` (option injection), control chars/newlines in values, and invalid custom terminal configs** must be rejected before saving `~/.ssh/config` AND before launching external terminals with actionable errors — pinned in **Task 4** (`ssh-config-core`) and **Task 8** (`terminal-launcher`).

---

## File Structure

```text
connmgr/
├── .agents/skills/                          # Project skills (100x-engineer, security-audit, dembrandt-skills)
├── .gitignore
├── Cargo.toml                               # Workspace manifest & shared dependency versions
├── locales/
│   ├── Default.yml                          # English localization (default & fallback)
│   └── id-id.yml                            # Indonesian localization
├── assets/
│   ├── fonts/                               # Bundled Inter + JetBrains Mono + license notices
│   └── tokens/
│       ├── ant-design.light.json            # Extracted/normalized Ant Design light tokens
│       ├── ant-design.dark.json             # Extracted/normalized Ant Design dark tokens
│       └── PROVENANCE.md                    # Token extraction command & mapping notes
└── crates/
    ├── i18n-core/
    │   ├── Cargo.toml
    │   └── src/lib.rs                       # LocaleCode, I18nCatalog, YAML flattener & {var} interpolation
    ├── design-tokens/
    │   ├── Cargo.toml
    │   └── src/lib.rs                       # ThemeVariant, HexColor, DesignTokens schema & validation
    ├── ssh-config-core/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                       # Public API exports
    │       ├── cst.rs                       # Lossless CST parser, serializer, HostDraft/HostEntryView
    │       ├── validate.rs                  # Directive/alias/port/forwarding validation
    │       └── store.rs                     # Atomic write, mtime+sha256 conflict check, 20-backup rotation
    ├── vault-core/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                       # Public API, VaultError, KeyringBackend, OsKeyringBackend
    │       ├── crypto.rs                    # CMVAULT1 binary format, Argon2id + XChaCha20-Poly1305 + AAD
    │       └── session.rs                   # VaultStore, VaultSession, zeroized secret maps
    ├── ssh-keys-core/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                       # Public API, KeyAlgorithm, DiscoveredKey, SshKeyManager
    │       └── perms.rs                     # Cross-platform 0600/0700 & Windows owner-only DACL helpers
    ├── askpass-core/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                       # LaunchPlan, InteractivePrompt*, AskpassServer, prompt classifier
    │       ├── ipc.rs                       # Unix Domain Socket (SO_PEERCRED) & Windows Named Pipe (user SID)
    │       └── bin/connmgr-helper.rs        # Console-subsystem --launch-ssh & SSH_ASKPASS responder
    ├── terminal-launcher/
    │   ├── Cargo.toml
    │   └── src/lib.rs                       # TerminalConfig, TerminalPreset, OS auto-detect, safe spawning
    └── app-ui/
        ├── Cargo.toml
        ├── src/
        │   ├── main.rs                      # eframe entry point (#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")])
        │   ├── settings.rs                  # settings.toml persistence
        │   ├── state.rs                     # Headless-testable AppState, auto-lock, IPC prompt queue
        │   ├── theme/mod.rs                 # Sole owner of Color32/Visuals/Style/FontId + dark-light
        │   ├── components/                  # Reusable Ant Design widgets (button, input, card, tag, modal, etc.)
        │   └── views/                       # login, header, connections, ssh_keys, settings_modal, prompt_modal, conflict_modal
        └── tests/
            └── style_hygiene.rs             # Enforces zero hardcoded/inline styling in views/**/*.rs
```

---

### Task 1: Project Skills Setup, Ant Design Token Extraction (`dembrandt`), Fonts & Workspace Skeleton

**Files:**
- Create: `.agents/skills/` (cloned/installed `100x-engineer-skill`, `security-audit-skill`, `dembrandt-skills`)
- Create: `assets/tokens/ant-design.light.json`
- Create: `assets/tokens/ant-design.dark.json`
- Create: `assets/tokens/PROVENANCE.md`
- Create: `assets/fonts/` (`Inter-Regular.ttf`, `Inter-Medium.ttf`, `Inter-SemiBold.ttf`, `JetBrainsMono-Regular.ttf`, `OFL.txt`)
- Create: `.gitignore`
- Create: `Cargo.toml`
- Create: stub `Cargo.toml` + `src/lib.rs` / `src/main.rs` for all 8 crates in `crates/`

**Interfaces:**
- Consumes: `dembrandt` CLI, external GitHub skill repos
- Produces: Compilable Cargo workspace skeleton, embedded-ready Ant Design Light/Dark JSON token files, bundled fonts, installed `.agents/skills/`

- [ ] **Step 1: Install the requested project skills into `.agents/skills/`**

Run:
```bash
npx skills add https://github.com/DeadInternetStudios/100x-engineer-skill --all --yes
npx skills add https://github.com/cloudflare/security-audit-skill --skill security-audit --yes
npx skills add https://github.com/dembrandt/dembrandt-skills --all --yes
```
*(If `npx skills` prompts or writes globally instead of `.agents/skills/`, clone each repo into `/tmp/` and copy its skill directories into `.agents/skills/`.)*
Verify each installed skill has a readable `SKILL.md` inside `.agents/skills/`.

- [ ] **Step 2: Extract Ant Design tokens with `dembrandt` and normalize light/dark JSON assets**

Run:
```bash
npx dembrandt https://ant.design --json > /tmp/ant-light-raw.json
npx dembrandt https://ant.design --dark-mode --json > /tmp/ant-dark-raw.json
```
*(If the live site blocks headless extraction, record the block in `assets/tokens/PROVENANCE.md` and emit canonical Ant Design v5 light & dark token JSON matching the exact `DesignTokens` schema: `colors` (`#1677ff` primary, `#ffffff`/`#141414` base, `#000000e0`/`#ffffffd9` text, `#52c41a` success, `#faad14` warning, `#ff4d4f` error, `#1677ff` info), `typography`, `spacing` (`4/8/12/16/20/24/32`), `radii` (`2/4/6/8`), `sizing` (`24/32/40`), `shadows`.)*
Save normalized files to `assets/tokens/ant-design.light.json` and `assets/tokens/ant-design.dark.json`, and document extraction command + schema mapping in `assets/tokens/PROVENANCE.md`.

- [ ] **Step 3: Bundle open-licensed UI and monospace fonts in `assets/fonts/`**

Install/copy `Inter` (Regular, Medium, SemiBold) and `JetBrains Mono` (Regular) `.ttf` files plus `OFL.txt` into `assets/fonts/`. Verify non-zero valid `.ttf` files.

- [ ] **Step 4: Write `.gitignore`, root `Cargo.toml`, and minimal crate stubs**

Create `.gitignore` (`target/`, `**/*.rs.bk`, `docs/security-audit/*.tmp`), root `Cargo.toml` (`resolver = "2"`, workspace members `crates/*`, `[workspace.package] edition = "2024"`, shared workspace dependencies), and minimal stub `Cargo.toml` + `src/lib.rs` (plus `src/main.rs` for `app-ui` and `src/bin/connmgr-helper.rs` for `askpass-core`).

- [ ] **Step 5: Verify workspace compiles cleanly**

Run: `cargo check --workspace`
Expected: `Finished` with exit code `0`.

- [ ] **Step 6: Commit**

```bash
git add .gitignore Cargo.toml assets/ crates/ .agents/
git commit -m "chore: initialize Cargo workspace, Ant Design tokens, fonts, and skills"
```

---

### Task 2: `crates/i18n-core` + `locales/Default.yml` & `locales/id-id.yml`

**Files:**
- Create: `locales/Default.yml`
- Create: `locales/id-id.yml`
- Modify: `crates/i18n-core/Cargo.toml`
- Modify: `crates/i18n-core/src/lib.rs`

**Interfaces:**
- Consumes: `locales/Default.yml`, `locales/id-id.yml`
- Produces:
  - `pub enum LocaleCode { Default, IdId }` (with `code(&self) -> &'static str`, `from_code(s: &str) -> Option<Self>`, `serde::Serialize`/`Deserialize`)
  - `pub struct I18nCatalog`
  - `I18nCatalog::load_embedded() -> Result<Self, I18nError>`
  - `I18nCatalog::load_with_override_dir(dir: &Path) -> Result<Self, I18nError>`
  - `I18nCatalog::t(&self, locale: LocaleCode, key: &str) -> String`
  - `I18nCatalog::t_args(&self, locale: LocaleCode, key: &str, args: &[(&str, &str)]) -> String`

- [ ] **Step 1: Write failing tests in `crates/i18n-core/src/lib.rs`**

Add unit tests in `#[cfg(test)] mod tests`:
- `embedded_locales_have_exact_key_and_placeholder_parity`: asserts `locales/Default.yml` and `locales/id-id.yml` parse without error, share the exact same flattened dot-key set, and extract the exact same `{placeholder}` set per key.
- `t_interpolates_named_args`: `cat.t_args(LocaleCode::IdId, "confirm.delete_key.body", &[("name", "id_ed25519"), ("count", "2")])` contains `"id_ed25519"` and `"2"` with no remaining `{name}`/`{count}`.
- `t_falls_back_from_selected_to_default_to_raw_key`: asserts missing `id-id` key falls back to `Default.yml` value, and unknown key returns the key string itself.
- `override_dir_replaces_embedded_strings`: writes temp `Default.yml` override and asserts `load_with_override_dir` uses the overridden value.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p i18n-core`
Expected: FAIL (unimplemented symbols / missing locale files).

- [ ] **Step 3: Author `locales/Default.yml` and `locales/id-id.yml`**

Populate complete nested translation trees for both English (`Default.yml`) and Indonesian (`id-id.yml`) covering: `app`, `nav`, `auth` (master password login/setup/unlock/error/keyring), `connections` (list, search, quick connect, form basic/network/custom/raw, actions, unsaved guard, validation errors), `ssh_keys` (list, badges, generate modal, copy, fix permissions, delete warning), `settings` (theme, language, terminal, vault, backups), `prompts` (host key confirm, password retry, OTP, cancel), `conflict` (external modification dialog), and `errors` (ssh missing, terminal missing, IPC timeout).

- [ ] **Step 4: Implement `crates/i18n-core/src/lib.rs`**

Embed both YAML files via `include_str!("../../../locales/Default.yml")` and `include_str!("../../../locales/id-id.yml")`, flatten nested YAML mappings into dot-separated `BTreeMap<String, String>`, implement `{var}` placeholder replacement, fallback chain `selected -> Default -> key`, and runtime override loading.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cargo test -p i18n-core`
Expected: PASS (`5 passed; 0 failed` or all parity/lookup tests green).

- [ ] **Step 6: Commit**

```bash
git add locales/ crates/i18n-core/
git commit -m "feat(i18n): add i18n-core with Default.yml and id-id.yml parity checks"
```

---

### Task 3: `crates/design-tokens`

**Files:**
- Modify: `crates/design-tokens/Cargo.toml`
- Modify: `crates/design-tokens/src/lib.rs`

**Interfaces:**
- Consumes: `assets/tokens/ant-design.light.json`, `assets/tokens/ant-design.dark.json`
- Produces:
  - `pub enum ThemeVariant { Light, Dark }`
  - `pub struct HexColor { pub r: u8, pub g: u8, pub b: u8, pub a: u8 }` (`from_hex(&str) -> Result<Self, TokenError>`, `relative_luminance(&self) -> f32`)
  - `pub struct DesignTokens { pub colors: ColorTokens, pub typography: TypographyTokens, pub spacing: SpacingTokens, pub radii: RadiusTokens, pub sizing: SizingTokens, pub shadows: ShadowTokens }`
  - `DesignTokens::embedded(variant: ThemeVariant) -> Result<Self, TokenError>`
  - `DesignTokens::from_json_str(raw: &str) -> Result<Self, TokenError>`

- [ ] **Step 1: Write failing tests in `crates/design-tokens/src/lib.rs`**

Add unit tests:
- `embedded_light_and_dark_tokens_parse_and_preserve_contrast`: loads both `ThemeVariant::Light` and `ThemeVariant::Dark`, verifies `dark.colors.bg_base.relative_luminance() < light.colors.bg_base.relative_luminance()`, `light.colors.text_primary.relative_luminance() < light.colors.bg_base.relative_luminance()`, and `dark.colors.text_primary.relative_luminance() > dark.colors.bg_base.relative_luminance()`.
- `hex_color_parses_6_and_8_digits_and_rejects_invalid`: verifies `#1677ff`, `#ffffffd9` (`a == 217`), and `Err` on `"#xyz"`, `"1677ff"`, or `"#12345"`.
- `from_json_str_rejects_incomplete_schema`: asserts missing required color token returns `Err(TokenError::...)`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p design-tokens`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/design-tokens/src/lib.rs`**

Define `ThemeVariant`, `HexColor` (custom `serde::Deserialize` validating `#RRGGBB` / `#RRGGBBAA`), and the full `DesignTokens` hierarchy matching `assets/tokens/ant-design.{light,dark}.json`, embedded with `include_str!`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p design-tokens`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/design-tokens/
git commit -m "feat(design-tokens): add typed Ant Design token loader and contrast checks"
```

---

### Task 4: `crates/ssh-config-core` — Lossless CST Parser, Validator & Atomic Writer

**Files:**
- Modify: `crates/ssh-config-core/Cargo.toml`
- Create: `crates/ssh-config-core/src/cst.rs`
- Create: `crates/ssh-config-core/src/validate.rs`
- Create: `crates/ssh-config-core/src/store.rs`
- Modify: `crates/ssh-config-core/src/lib.rs`

**Interfaces:**
- Consumes: `sha2`, `directories`, `ssh-keys-core` not required (uses pure `PathBuf` strings)
- Produces:
  - `pub struct ForwardRule { pub bind_and_target: String }`
  - `pub struct HostDraft { pub patterns: Vec<String>, pub hostname: Option<String>, pub user: Option<String>, pub port: Option<u16>, pub identity_files: Vec<String>, pub identities_only: Option<bool>, pub proxy_jump: Option<String>, pub proxy_command: Option<String>, pub forward_agent: Option<bool>, pub server_alive_interval: Option<u32>, pub server_alive_count_max: Option<u32>, pub connect_timeout: Option<u32>, pub compression: Option<bool>, pub local_forwards: Vec<ForwardRule>, pub remote_forwards: Vec<ForwardRule>, pub dynamic_forwards: Vec<ForwardRule>, pub custom_directives: Vec<(String, String)> }`
  - `pub struct HostEntryView { pub index: usize, pub primary_alias: String, pub is_wildcard: bool, pub draft: HostDraft, pub raw_block: String }`
  - `pub enum ValidationError { InvalidAlias(String), ControlCharInField(&'static str), InvalidPort(String), InvalidNumericField(&'static str), InvalidForwardRule(&'static str), EmptyDirectiveKey }`
  - `pub enum SaveOutcome { Saved { backup_path: Option<PathBuf> }, ExternalConflict { disk_sha256: [u8; 32] } }`
  - `pub struct LoadedConfig { pub path: PathBuf, pub doc: SshConfigDoc, pub loaded_sha256: [u8; 32], pub loaded_mtime: Option<SystemTime> }`
  - `pub struct BackupEntry { pub path: PathBuf, pub timestamp_label: String, pub size_bytes: u64 }`
  - `SshConfigDoc::parse(input: &str) -> Self`, `serialize(&self) -> String`, `hosts(&self) -> Vec<HostEntryView>`, `duplicate_aliases(&self) -> Vec<String>`, `upsert_host(&mut self, original_index: Option<usize>, draft: &HostDraft) -> Result<usize, Vec<ValidationError>>`, `delete_host(&mut self, index: usize) -> Result<(), ConfigError>`
  - `SshConfigStore::default_path() -> Result<PathBuf, ConfigError>`, `load(path: &Path) -> Result<LoadedConfig, ConfigError>`, `save_atomic(loaded: &mut LoadedConfig, force_overwrite: bool) -> Result<SaveOutcome, ConfigError>`, `list_backups(config_path: &Path) -> Result<Vec<BackupEntry>, ConfigError>`, `restore_backup(config_path: &Path, backup_path: &Path) -> Result<(), ConfigError>`

- [ ] **Step 1: Write failing CST, validation, and store tests**

Write tests covering:
- **Review Focus #1 (`round_trip_preserves_crlf_equals_comments_match_and_include`):** parses a fixture containing `\r\n` line endings, `Include conf.d/*.conf`, `Match host *.internal`, `Port=2222`, lowercase `hostname 10.0.0.1 # primary`, multi-pattern `Host web-1 web-1.prod # prod`, and trailing comments; asserts `SshConfigDoc::parse(raw).serialize() == raw`.
- `upsert_host_edits_targeted_directives_without_touching_neighbors_or_unknown_directives`: edits `Port` and `User` on a block that has `ControlMaster auto` and inline comments; asserts `ControlMaster auto` and neighboring blocks/comments remain byte-identical, and `Port=2222` updates in place without creating a duplicate `Port` line.
- **Review Focus #5 (`validate_rejects_dash_alias_control_chars_and_bad_port`):** asserts `upsert_host` returns `Err` for `Host` `"-oProxyCommand=id"`, values containing `\n` or `\0`, and `Port 0` / `Port 65536` (and checks forwarding syntax validation).
- `duplicate_aliases_detected`: two `Host prod` blocks surface `"prod"` in `duplicate_aliases()`.
- `store_detects_external_modification_and_rotates_20_backups`: loads file, modifies disk externally, asserts `save_atomic(..., false)` returns `SaveOutcome::ExternalConflict`, then saves 25 times with `force_overwrite = true` and asserts `.connmgr-backups/` contains at most 20 files, `0700` dir / `0600` files on Unix.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p ssh-config-core`
Expected: FAIL.

- [ ] **Step 3: Implement `cst.rs`, `validate.rs`, `store.rs`, and `lib.rs`**

- `cst.rs`: lossless line/block CST capturing raw line endings (`\r\n` vs `\n`), indentation, separator (` ` vs `=`), inline comment trivia, `IncludeDirective` (preserved verbatim), `MatchBlock` (preserved verbatim), `GlobalDirective`, and `HostBlock` (editable via `HostDraft` while preserving unknown directives and untouched lines).
- `validate.rs`: strict validation before serialization.
- `store.rs`: SHA-256 + mtime tracking, rolling backups in `<ssh_dir>/.connmgr-backups/` (max 20, `0700`/`0600` Unix, owner-only Windows DACL), temp file + `sync_all()` + atomic rename.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p ssh-config-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ssh-config-core/
git commit -m "feat(ssh-config): add lossless CST parser, validator, atomic store, and 20-backup rotation"
```

---

### Task 5: `crates/vault-core` — Hybrid Encrypted Vault (`CMVAULT1`)

**Files:**
- Modify: `crates/vault-core/Cargo.toml`
- Create: `crates/vault-core/src/crypto.rs`
- Create: `crates/vault-core/src/session.rs`
- Modify: `crates/vault-core/src/lib.rs`

**Interfaces:**
- Consumes: `argon2`, `chacha20poly1305`, `zeroize`, `secrecy`, `keyring`, `directories`, `rand`
- Produces:
  - `pub enum VaultError { WrongPassword, CorruptedFormat(&'static str), Locked, KeyringUnavailable(String), Io(std::io::Error) }`
  - `pub trait KeyringBackend: Send + Sync { fn get_unlock_secret(&self, account: &str) -> Result<Option<SecretString>, VaultError>; fn set_unlock_secret(&self, account: &str, secret: &SecretString) -> Result<(), VaultError>; fn delete_unlock_secret(&self, account: &str) -> Result<(), VaultError>; }`
  - `pub struct OsKeyringBackend;`
  - `pub struct VaultStore;` (`default_path()`, `exists(path)`, `initialize(path, master_password) -> Result<VaultSession, VaultError>`, `unlock(path, master_password) -> Result<VaultSession, VaultError>`, `unlock_via_keyring(path, backend) -> Result<Option<VaultSession>, VaultError>`, `store_in_keyring(backend, master_password)`, `clear_keyring(backend)`)
  - `pub struct VaultSession` (`set_host_password(&mut self, alias: &str, pw: SecretString)`, `get_host_password(&self, alias: &str) -> Option<&SecretString>`, `remove_host_password(&mut self, alias: &str) -> bool`, `has_host_password(&self, alias: &str) -> bool`, `rename_host(&mut self, old: &str, new: &str) -> bool`, `set_key_passphrase(&mut self, key_path: &Path, pp: SecretString)`, `get_key_passphrase(&self, key_path: &Path) -> Option<&SecretString>`, `remove_key_passphrase(&mut self, key_path: &Path) -> bool`, `has_key_passphrase(&self, key_path: &Path) -> bool`, `change_master_password(&mut self, current: &SecretString, next: &SecretString) -> Result<(), VaultError>`, `save(&mut self) -> Result<(), VaultError>`, `lock(self)`)

- [ ] **Step 1: Write failing tests in `crates/vault-core`**

Add tests covering:
- `initialize_save_unlock_and_full_payload_encryption`: initializes vault, stores password `"s3cr3t!"` for `"prod-bastion-01"` and passphrase for `"/tmp/id_ed25519"`, saves, reads raw bytes of `vault.cmv`, asserts `"prod-bastion-01"` and `"s3cr3t!"` do NOT appear in raw bytes, then unlocks and verifies retrieval.
- **Review Focus #2 (`wrong_password_vs_corrupted_header_or_truncated_file`):** asserts unlocking with bad password returns `Err(VaultError::WrongPassword)`; flipping a header AAD byte or truncating `vault.cmv` returns `Err(VaultError::CorruptedFormat(_))`; asserts original file bytes remain untouched on failed unlock.
- `argon2_enforces_minimum_cost_parameters`: verifies header parameters meet `m_cost >= 65536` KiB, `t_cost >= 3`, `p_cost >= 1`.
- `rename_host_migrates_password_and_change_master_password_rekeys`: tests `rename_host` + `change_master_password` + old password rejection.
- `hybrid_keyring_unlock_and_graceful_fallback`: uses a mock `KeyringBackend` returning a secret, `None`, and `Err(KeyringUnavailable(...))` to verify auto-unlock vs fallback to Master Password prompt.
- `vault_file_written_with_0600_permissions_on_unix`: verifies `mode & 0o777 == 0o600`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p vault-core`
Expected: FAIL.

- [ ] **Step 3: Implement `crypto.rs`, `session.rs`, and `lib.rs`**

- `crypto.rs`: `CMVAULT1` header (magic `[u8; 8]`, u16 version, u32 `m_cost`, u32 `t_cost`, u32 `p_cost`, `[u8; 32]` salt, `[u8; 24]` nonce) bound as AAD to `XChaCha20-Poly1305`; Argon2id key derivation into `Zeroizing<[u8; 32]>`.
- `session.rs`: `BTreeMap<String, SecretString>` for host passwords and canonicalized key paths, atomic write with `0600` (Unix) / owner-only DACL (Windows), `ZeroizeOnDrop` on key material and secret maps.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p vault-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/vault-core/
git commit -m "feat(vault): add Argon2id + XChaCha20-Poly1305 encrypted vault with keyring backend"
```

---

### Task 6: `crates/ssh-keys-core` — Pure-Rust SSH Key Manager

**Files:**
- Modify: `crates/ssh-keys-core/Cargo.toml`
- Create: `crates/ssh-keys-core/src/perms.rs`
- Modify: `crates/ssh-keys-core/src/lib.rs`

**Interfaces:**
- Consumes: `ssh-key`, `secrecy`, `rand`, `windows-sys` (on Windows)
- Produces:
  - `pub enum KeyAlgorithm { Ed25519, Rsa4096, EcdsaP256, EcdsaP384 }`
  - `pub enum KeyPermissionStatus { Secure, TooPermissive(u32), Unknown }`
  - `pub struct DiscoveredKey { pub name: String, pub private_path: PathBuf, pub public_path: Option<PathBuf>, pub algorithm: String, pub bits: usize, pub fingerprint_sha256: String, pub comment: String, pub is_encrypted: bool, pub permission_status: KeyPermissionStatus, pub linked_hosts: Vec<String> }`
  - `pub struct GenerateKeyRequest { pub ssh_dir: PathBuf, pub filename: String, pub algorithm: KeyAlgorithm, pub comment: String, pub passphrase: Option<SecretString>, pub overwrite: bool }`
  - `pub struct SshKeyManager;` (`default_ssh_dir()`, `discover(ssh_dir, referenced_by)`, `generate(req)`, `fix_permissions(private_key_path)`, `read_public_key(private_key_path)`, `delete_key_pair(private_key_path)`)

- [ ] **Step 1: Write failing tests in `crates/ssh-keys-core`**

Add tests covering:
- `generate_and_inspect_ed25519_rsa4096_and_ecdsa_with_passphrase`: generates Ed25519 (unencrypted) and ECDSA P-256 (passphrase-encrypted) + RSA-4096 (can gate RSA-4096 or run directly as fast test), verifies `discover` reports `SHA256:...` fingerprint, `is_encrypted`, `linked_hosts`, and `ssh_key::PrivateKey::from_openssh_file` decrypts encrypted key with the passphrase.
- **Review Focus #4 (`discover_skips_non_key_files_and_flags_permissive_keys`):** places `known_hosts`, `authorized_keys`, `config`, and random binary garbage alongside keys in a temp `.ssh/` dir; sets one private key to `0o644`; asserts `discover` succeeds cleanly, marks the `0o644` key `TooPermissive(0o644)`, and `fix_permissions` restores `0o600`.
- `generate_refuses_overwrite_unless_explicitly_requested`: asserts `Err(KeyError::AlreadyExists(_))` when `overwrite == false` and succeeds when `overwrite == true`.
- `delete_key_pair_removes_both_private_and_pub`: deletes both files cleanly.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p ssh-keys-core`
Expected: FAIL.

- [ ] **Step 3: Implement `perms.rs` and `lib.rs`**

- `perms.rs`: Unix `0700` dir / atomic `0600` private key (`OpenOptionsExt::mode(0o600)`) / `0644` `.pub` / mode check & `chmod` fix; Windows owner-only DACL via `SetNamedSecurityInfoW` (`windows-sys`).
- `lib.rs`: Pure-Rust `ssh-key` generation, OpenSSH `.pub` emission, non-key file filtering, fingerprint inspection, and safe deletion.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p ssh-keys-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ssh-keys-core/
git commit -m "feat(ssh-keys): add pure-Rust key generation, inspection, and strict OS ACLs"
```

---

### Task 7: `crates/askpass-core` + `connmgr-helper` Binary — Local Peer-Auth IPC & Interactive Prompt Channel

**Files:**
- Modify: `crates/askpass-core/Cargo.toml`
- Create: `crates/askpass-core/src/ipc.rs`
- Modify: `crates/askpass-core/src/lib.rs`
- Modify: `crates/askpass-core/src/bin/connmgr-helper.rs`

**Interfaces:**
- Consumes: `secrecy`, `zeroize`, `serde`, `rand`, `windows-sys` (on Windows)
- Produces:
  - `pub struct LaunchPlan { pub host_alias: String, pub ssh_config_path: Option<PathBuf>, pub ssh_binary: PathBuf, pub host_password: Option<SecretString>, pub key_passphrase: Option<SecretString> }`
  - `pub enum InteractivePromptKind { HostKeyConfirm, Password, Otp }`
  - `pub struct InteractivePromptRequest { pub kind: InteractivePromptKind, pub prompt_text: String, pub reply_tx: std::sync::mpsc::SyncSender<InteractivePromptResponse> }`
  - `pub enum InteractivePromptResponse { Answer(SecretString), Confirm(bool), Cancel }`
  - `pub struct AskpassSessionHandle { pub session_id: String, ... }`
  - `pub struct AskpassServer;` (`start_session(plan: LaunchPlan, prompt_tx: std::sync::mpsc::Sender<InteractivePromptRequest>) -> Result<AskpassSessionHandle, AskpassError>`, `start_session_with_timeouts(...)` for fast timeout tests)
  - `pub enum PromptClass { KeyPassphrase(Option<String>), HostPassword, HostKeyConfirm, Otp, Unknown }`
  - `classify_ssh_prompt(prompt: &str) -> PromptClass`
  - `connmgr-helper` binary: handles `--launch-ssh <session_id>` and `CONNMGR_ASKPASS_SESSION` askpass invocation

- [ ] **Step 1: Write failing unit & headless integration tests**

Add tests covering:
- `session_id_is_strictly_alphanumeric_and_prompt_classifier_matches_openssh_prompts`: verifies `session_id` matches `^[A-Za-z0-9_-]{32}$`, and `classify_ssh_prompt` distinguishes `"Enter passphrase for key '/home/u/.ssh/id_ed25519':"`, `"user@10.0.0.1's password:"`, `"Are you sure you want to continue connecting (yes/no/[fingerprint])?"`, and `"Verification code:"`.
- `stage1_pickup_ttl_expires_if_unclaimed`: creates session with 100ms pickup TTL, sleeps 200ms, asserts `--launch-ssh` fails to claim.
- **Review Focus #3 (`mock_ssh_askpass_vault_single_try_interactive_fallback_and_cancel`):** builds a tiny mock `ssh` test helper (Rust test binary or cross-platform script) and drives `connmgr-helper --launch-ssh <id>` end-to-end:
  1. When `LaunchPlan` has `host_password = Some("pw1")`, mock `ssh` receives `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, and gets `"pw1"` on first prompt.
  2. When mock `ssh` emits a *second* password prompt (simulating wrong password), `connmgr-helper` does NOT auto-replay `"pw1"` and forwards to `prompt_tx` (`InteractivePromptKind::Password`), receiving `"pw2"`.
  3. When mock `ssh` emits a host-key prompt, `prompt_tx` receives `InteractivePromptKind::HostKeyConfirm` and `Confirm(true)` returns `"yes"`.
  4. When GUI sends `InteractivePromptResponse::Cancel`, askpass exits non-zero immediately without hanging.
  5. When `LaunchPlan` has neither `host_password` nor `key_passphrase`, `SSH_ASKPASS_REQUIRE` is NOT set in mock `ssh` environment.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p askpass-core`
Expected: FAIL.

- [ ] **Step 3: Implement `ipc.rs`, `lib.rs`, and `src/bin/connmgr-helper.rs`**

- `ipc.rs`: Unix Domain Socket in `0700` runtime dir with `0600` socket file + `SO_PEERCRED` (Linux) / `getpeereid` (macOS) UID verification; Windows Named Pipe with current-user-only SID security descriptor.
- `lib.rs`: Two-stage TTL (30s pickup / 5-min auth session lifetime once claimed until `ssh` exit notification), bounded 1 auto-try per vault secret, interactive forwarding over `prompt_tx`.
- `connmgr-helper.rs`: Dispatches `CONNMGR_ASKPASS_SESSION` first (reads prompt arg, queries IPC, writes secret + `\n` to stdout or exits 1 on cancel, zeroes buffers) and `--launch-ssh <session_id>` (validates `[A-Za-z0-9_-]`, fetches descriptor, spawns `ssh` with explicit argv array and no shell, sends exit notification when `ssh` terminates).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p askpass-core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/askpass-core/
git commit -m "feat(askpass): add peer-authenticated IPC, connmgr-helper trampoline, and interactive prompt bridge"
```

---

### Task 8: `crates/terminal-launcher` — Cross-Platform External Terminal Launcher

**Files:**
- Modify: `crates/terminal-launcher/Cargo.toml`
- Modify: `crates/terminal-launcher/src/lib.rs`

**Interfaces:**
- Consumes: `serde`
- Produces:
  - `pub enum TerminalPreset { Ghostty, Kitty, Alacritty, WezTerm, GnomeTerminal, Konsole, Xfce4Terminal, Foot, Xterm, MacOsTerminalApp, MacOsITerm2, MacOsWarp, WindowsTerminal, PowerShellCore, WindowsPowerShell, Cmd }`
  - `pub enum TerminalConfig { Auto, Preset(TerminalPreset), Custom { executable: PathBuf, args: Vec<String> } }`
  - `pub struct LaunchCommand { pub program: PathBuf, pub args: Vec<String> }`
  - `pub enum LaunchError { InvalidSessionId, MissingSshBinary(PathBuf), NoTerminalDetected, MissingTerminalBinary(PathBuf), SpawnFailed(std::io::Error) }`
  - `pub struct TerminalLauncher;` (`detect_available()`, `resolve_helper_exe() -> Result<PathBuf, LaunchError>`, `preflight(ssh_bin: &Path, config: &TerminalConfig) -> Result<(), LaunchError>`, `build_command(config: &TerminalConfig, helper_exe: &Path, session_id: &str) -> Result<LaunchCommand, LaunchError>`, `spawn(cmd: &LaunchCommand) -> Result<(), LaunchError>`)

- [ ] **Step 1: Write failing tests in `crates/terminal-launcher/src/lib.rs`**

Add tests covering:
- **Review Focus #5 (`build_command_rejects_non_alphanumeric_session_id_and_missing_binaries`):** rejects `session_id` like `"abc; rm -rf /"` or `"a b"` with `Err(LaunchError::InvalidSessionId)`, and `preflight` returns `MissingSshBinary` / `MissingTerminalBinary` for non-existent paths.
- `build_command_produces_injection_safe_argv_for_linux_macos_and_windows_presets`: verifies Linux `gnome-terminal -- <helper> --launch-ssh <id>`, `alacritty -e <helper> --launch-ssh <id>`, macOS `osascript` `on run argv` positional args, Windows `wt.exe -- <helper> --launch-ssh <id>` and `cmd.exe /k <helper> --launch-ssh <id>`.
- `custom_terminal_substitutes_exe_and_args_placeholders_without_shell`: verifies `{exe}` / `{args}` substitution produces flat `Vec<String>` passed directly to `Command::args` with zero `sh -c` / `cmd /c`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p terminal-launcher`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/terminal-launcher/src/lib.rs`**

Implement OS-specific auto-detection orders from spec Section 5.5, `PATH` executable lookup without spawning shells, `resolve_helper_exe()` locating `connmgr-helper` next to `current_exe()`, and injection-safe `LaunchCommand` building & spawning.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p terminal-launcher`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/terminal-launcher/
git commit -m "feat(terminal-launcher): add multiplatform terminal detection and injection-safe launch commands"
```

---

### Task 9: `crates/app-ui` — Settings, Centralized Ant Design Theme Engine, Component Library & Style-Hygiene Gate

**Files:**
- Modify: `crates/app-ui/Cargo.toml`
- Create: `crates/app-ui/src/lib.rs`
- Create: `crates/app-ui/src/settings.rs`
- Create: `crates/app-ui/src/theme/mod.rs`
- Create: `crates/app-ui/src/components/mod.rs` (and focused submodules: `button.rs`, `input.rs`, `card.rs`, `tag.rs`, `modal.rs`, `alert.rs`, `tabs.rs`, `form.rs`)
- Create: `crates/app-ui/tests/style_hygiene.rs`

**Interfaces:**
- Consumes: `design-tokens`, `i18n-core`, `terminal-launcher`, `eframe`, `egui`, `dark-light`, `directories`, `toml`
- Produces:
  - `pub enum ThemeMode { System, Light, Dark }`
  - `pub struct AppSettings { pub theme_mode: ThemeMode, pub locale: LocaleCode, pub terminal: TerminalConfig, pub vault_autolock_minutes: u32, pub use_os_keyring: bool, pub ssh_config_path: Option<PathBuf> }` (`load_from_path`, `save_to_path`, `default_path`)
  - `pub struct AntTheme { pub tokens: DesignTokens, pub variant: ThemeVariant }` (`from_mode(mode: ThemeMode) -> Self`, `install_fonts(ctx: &egui::Context)`, `apply(ctx: &egui::Context, mode: ThemeMode) -> Self`, color/spacing/radius/typography accessors)
  - Reusable styled widgets in `components/`: `ant_button`, `ant_input`, `ant_select`, `ant_card`, `ant_tag`, `ant_badge`, `ant_modal`, `ant_alert`, `ant_tabs`, `ant_switch`, `ant_form_item`, `ant_empty`, `ant_divider`

- [ ] **Step 1: Write failing tests for `settings.rs`, `theme/mod.rs`, and `tests/style_hygiene.rs`**

- `settings_toml_round_trips_and_defaults_safely`: tests default values (`ThemeMode::System`, `LocaleCode::Default`, `TerminalConfig::Auto`, `vault_autolock_minutes == 15`, `use_os_keyring == false`) and round-trip TOML save/load.
- `ant_theme_maps_light_and_dark_tokens_without_panic`: verifies `AntTheme::from_mode` resolves light/dark `DesignTokens` and constructs `egui::Style` + `egui::Visuals`.
- `style_hygiene_rejects_inline_styling_in_views`: scans `crates/app-ui/src/views/**/*.rs` and fails if any line contains `Color32::from_`, `Color32::BLACK`, `Color32::WHITE`, `Visuals::`, `FontId::`, `Margin::same`, or `#` hex color literals (`#[0-9a-fA-F]{6}`), AND includes a unit test proving the scanner catches a synthetic violation string.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p app-ui`
Expected: FAIL.

- [ ] **Step 3: Implement `settings.rs`, `theme/mod.rs`, `components/`, and `tests/style_hygiene.rs`**

Ensure `theme/mod.rs` embeds `assets/fonts/` (`Inter` + `JetBrains Mono`) and is the **sole** owner of `egui::Color32`, `egui::Visuals`, `egui::Style`, `egui::Stroke`, `egui::CornerRadius`, and `egui::FontId`. Ensure every component in `components/` reads strictly from `&AntTheme`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p app-ui`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/app-ui/src/settings.rs crates/app-ui/src/theme/ crates/app-ui/src/components/ crates/app-ui/tests/style_hygiene.rs crates/app-ui/Cargo.toml
git commit -m "feat(app-ui): add settings, Ant Design token theme engine, components, and style-hygiene test"
```

---

### Task 10: `crates/app-ui` — Startup Login Gate, Workspaces, Interactive Prompt Modal & Full Integration

**Files:**
- Create: `crates/app-ui/src/state.rs`
- Create: `crates/app-ui/src/views/mod.rs`
- Create: `crates/app-ui/src/views/login.rs`
- Create: `crates/app-ui/src/views/header.rs`
- Create: `crates/app-ui/src/views/connections.rs`
- Create: `crates/app-ui/src/views/ssh_keys.rs`
- Create: `crates/app-ui/src/views/settings_modal.rs`
- Create: `crates/app-ui/src/views/prompt_modal.rs`
- Create: `crates/app-ui/src/views/conflict_modal.rs`
- Modify: `crates/app-ui/src/main.rs`

**Interfaces:**
- Consumes: `ssh-config-core`, `vault-core`, `ssh-keys-core`, `askpass-core`, `terminal-launcher`, `i18n-core`, `design-tokens`, `theme`, `components`, `settings`
- Produces:
  - `pub enum AuthGateState { FirstTimeSetup, Locked }`
  - `pub enum ActiveTab { Connections, SshKeys }`
  - `pub struct AppState` (headless state controller driving setup/unlock/auto-lock, profile CRUD + rename vault migration, external conflict resolution, key discovery/generation/permission-fix/delete, IPC `AskpassServer` session handling & queued `InteractivePromptRequest` modal responses, and settings persistence)
  - `connmgr` desktop GUI binary (`#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`)

- [ ] **Step 1: Write failing headless `AppState` integration tests in `crates/app-ui/src/state.rs`**

Add tests covering:
- `startup_setup_unlock_autolock_and_manual_lock`: verifies initial `FirstTimeSetup` when no vault exists -> setup creates `vault.cmv` and unlocks -> advancing idle clock past `vault_autolock_minutes` zeroes session and returns to `Locked` -> valid password unlocks again.
- `profile_save_rename_migrates_vault_password_and_detects_conflict`: creates profile with vault password -> saves `~/.ssh/config` -> renames `Host` alias -> verifies vault password moved to new alias -> modifies `~/.ssh/config` externally -> save triggers pending conflict state.
- `interactive_prompt_queue_forwards_reply_and_cancel`: pushes `InteractivePromptRequest` into `AppState`'s queue -> responds via `submit_active_prompt` and `cancel_active_prompt` -> verifies receiver gets exact `Confirm`/`Answer`/`Cancel`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p app-ui`
Expected: FAIL.

- [ ] **Step 3: Implement `state.rs`, all `views/*.rs` modules (using ONLY `AntTheme` + `components/`), and `main.rs`**

Implement every screen and flow from spec Section 5.8:
- `views/login.rs`: Master Password login & First-Time Vault Setup card.
- `views/header.rs`: Navigation tabs (`Connections`, `SSH Keys`), search box (`Ctrl/Cmd+K`), `Lock Vault` button, Settings gear.
- `views/connections.rs`: Filterable sidebar + Quick Connect + 4-tab detail editor (`Basic`, `Network & Tunnel`, `Custom Directives`, `Raw Config`), `Ctrl/Cmd+S` save, unsaved-changes guard, Duplicate/Delete.
- `views/ssh_keys.rs`: Key table/cards with SHA-256 fingerprint, permission badge + `Fix Permissions`, `Generate Key` modal (with `Save passphrase to Vault`), `Copy Public Key`, `View Public Key`, `Delete` with linked-host warning.
- `views/settings_modal.rs`: Theme (`System`/`Light`/`Dark`), Language (`Default`/`id-id`), Terminal (`Auto`/presets/`Custom`), Vault (change password, auto-lock minutes, OS Keyring opt-in toggle), `~/.ssh/config` path + backup restore list.
- `views/prompt_modal.rs` & `views/conflict_modal.rs`: Queued interactive SSH prompt modal and external config conflict modal.

- [ ] **Step 4: Run all tests including `style_hygiene` across `views/`**

Run: `cargo test --workspace`
Expected: PASS (all core crates, `AppState` integration tests, i18n parity, and `style_hygiene` green).

- [ ] **Step 5: Commit**

```bash
git add crates/app-ui/
git commit -m "feat(app-ui): implement startup vault gate, workspaces, interactive SSH modals, and main app"
```

---

### Task 11: Security Audit (`cloudflare/security-audit-skill`), Independent Review & Final Release Verification

**Files:**
- Create: `docs/security-audit/REPORT.md`
- Create: `docs/security-audit/FINDINGS-DETAIL.md`
- Create: `docs/security-audit/NEEDS-VALIDATION.md`
- Modify: any audited crate files if findings require remediation + regression tests

**Interfaces:**
- Consumes: `.agents/skills/` (`security-audit`, `100x-engineer-skill`, `dembrandt-skills`), entire `connmgr` workspace
- Produces: Verified security audit report with zero unresolved Critical/High findings, passing full workspace checks, cross-target checks, and live GUI launch smoke verification.

- [ ] **Step 1: Execute the 6-stage `cloudflare/security-audit-skill` workflow**

Read `.agents/skills/security-audit/SKILL.md` and run all 6 stages (Reconnaissance, Coverage-Led Hunting, Candidate Validation, Structured Output, Independent Verification, Reporting) targeting `vault-core`, `askpass-core`, `ssh-keys-core`, `ssh-config-core`, and `terminal-launcher`. Save reports under `docs/security-audit/`.

- [ ] **Step 2: Remediate any validated Critical/High/Medium findings with TDD regression tests**

Fix any validated finding with a failing test first, verify the fix passes, and re-verify in `docs/security-audit/REPORT.md`.

- [ ] **Step 3: Run full formatting, lint, test, build, and live smoke checks**

Run:
```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
```
Check available cross-targets (`rustup target list --installed`) and run `cargo check` for any installed Windows/macOS targets. Run a live GUI smoke launch of `target/debug/connmgr` on the local Wayland/X11 display and verify clean startup without panics.

- [ ] **Step 4: Final Commit**

```bash
git add docs/security-audit/ crates/
git commit -m "chore(audit): complete security audit and final verification"
```

---

### Task 12: Detected Installed Default Terminal Selector & Final Whole-Branch Review Fix Wave

**Files:**
- Modify: `docs/superpowers/specs/2026-12-01-ssh-connection-manager-design.md`
- Modify: `docs/superpowers/plans/2026-12-01-ssh-connection-manager.md`
- Modify: `crates/terminal-launcher/src/lib.rs`
- Modify: `crates/app-ui/src/state.rs`
- Modify: `crates/app-ui/src/views/settings_modal.rs`
- Modify: `crates/app-ui/src/views/mod.rs`
- Modify: `crates/app-ui/src/views/connections.rs`
- Modify: `crates/app-ui/src/views/header.rs`
- Modify: `crates/app-ui/src/components/tabs.rs`
- Modify: `locales/Default.yml`
- Modify: `locales/id-id.yml`
- Modify: `docs/security-audit/REPORT.md`

**Interfaces:**
- Consumes: `TerminalLauncher`, `AppState`, `AntTheme`, `I18nCatalog`
- Produces:
  - `TerminalPreset::{Ptyxis, GnomeConsole, Tilix, Terminator}`
  - `pub struct DetectedTerminal { pub preset: TerminalPreset, pub display_name: &'static str, pub executable_path: PathBuf }`
  - `TerminalLauncher::detect_installed() -> Vec<DetectedTerminal>` (with `detect_available()` delegating to it)
  - Cached `SettingsModalState::detected_terminals` + `AppState::refresh_detected_terminals()` + UI selector listing only installed terminals + `Auto` + `Custom` + **Rescan**
  - Final review fixes: IPv6 Quick Connect brackets (`ssh://ops@[::1]:2222`), `!has_open_modal()` gating on `Ctrl/Cmd+S` and `Ctrl/Cmd+K`, `860px`-safe wrapping header & scoped `ant_tabs` baseline, `loaded_config` sync before `vault.save()`, `REPORT.md` repo-relative link, stale key passphrase cleanup on unencrypted overwrite, default `-F` omission, and localization cleanups.

- [ ] **Step 1: Write failing tests for `detect_installed()`, new Linux presets, IPv6 brackets, modal shortcut gating, `loaded_config` sync, and Settings terminal selection**
- [ ] **Step 2: Run targeted tests to verify they fail**
- [ ] **Step 3: Implement Task 12 feature and Final Review fixes across `terminal-launcher`, `app-ui`, `locales/`, and `docs/security-audit/REPORT.md`**
- [ ] **Step 4: Run full workspace checks (`fmt --check`, `clippy -D warnings`, `test --workspace --offline --locked`, `test -p ssh-keys-core --release --offline --locked -- --include-ignored`, `build --workspace --offline --locked`)**
- [ ] **Step 5: Commit and write `task-12-report.md`**
