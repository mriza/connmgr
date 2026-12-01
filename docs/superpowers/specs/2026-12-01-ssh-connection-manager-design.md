# SSH Connection Manager (`connmgr`) — Design Specification

Date: 2026-12-01  
Status: Draft for Review

---

## 1. Intent & Why

Managing SSH connections across multiple servers typically means manually editing `~/.ssh/config` (`%USERPROFILE%\.ssh\config` on Windows), inspecting/generating SSH keys in `~/.ssh/`, and separately remembering or copying server passwords or key passphrases because native OpenSSH does not store passwords. Manual editing of `~/.ssh/config` is error-prone (typos, broken indentation, accidental overwrite of comments or complex directives, or weak private key permissions).

**`connmgr`** (working binary/workspace name — **Architect Call**) is a **pure-Rust, multiplatform desktop GUI** (Linux, macOS, Windows) that solves this cleanly:
- Treats **`~/.ssh/config` as the single source of truth** for SSH connection profiles via direct, lossless editing — eliminating any duplicate profile database.
- Fills OpenSSH's missing capability — **password & passphrase storage and delivery** — via a hybrid encrypted local vault and OpenSSH-native `SSH_ASKPASS` IPC delivery.
- Integrates **SSH key management** directly over `~/.ssh/`.
- Launches interactive SSH sessions in the user's **external terminal** across Linux, macOS, and Windows.
- Delivers a clean, structured **Ant Design-inspired UI** in `egui`/`eframe`, styled exclusively through externalized design tokens (no hardcoded/inline styling), supporting **Light / Dark / Follow System** themes and **English / Indonesian** localization (`locales/Default.yml` and `locales/id-id.yml`).

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Direct, lossless `~/.ssh/config` editing:** Read and write `~/.ssh/config` directly while preserving comments, blank lines, indentation, line endings (LF/CRLF), unknown directives, `Host` ordering, and `Match` blocks untouched. Validate inputs before save, write atomically, keep rolling backups, and detect external file modifications.
2. **Hybrid encrypted credential vault:** Store only secrets unsupported by `~/.ssh/config` (host passwords and key passphrases) in an encrypted local vault (`Argon2id` + `XChaCha20-Poly1305`), with optional opt-in OS Keyring integration to store the unlock key.
3. **Secure cross-platform secret delivery (`SSH_ASKPASS`):** Deliver stored passwords/passphrases to `ssh` spawned inside an external terminal without `sshpass`, without passing secrets via CLI arguments, long-lived environment variables, or plaintext temp files.
4. **Built-in SSH Key Manager:** Discover existing keys in `~/.ssh/`, inspect algorithm/bit-length/SHA-256 fingerprint/comment/encryption status and host cross-references, copy public keys, generate new keys (`Ed25519`, `RSA-4096`, `ECDSA P-256/P-384`) with strict OS permissions/ACLs, link keys to profiles, and safely delete keys with reference warnings.
5. **Cross-platform External Terminal Launcher:** Auto-detect default terminals on Linux, macOS, and Windows, plus allow preset selection or custom terminal configuration in Settings.
6. **Zero-hardcoded-styling Ant Design UI (`egui`/`eframe`):** Driven 100% by externalized JSON design tokens (extracted from `https://ant.design` via `dembrandt` for Light & Dark modes), mapped in a single centralized `theme/` module and exposed through reusable `components/`. Enforced by an automated test.
7. **Theme & Multilanguage Support:** Light, Dark, and Follow System themes; runtime language switching backed by `locales/Default.yml` (English default/fallback) and `locales/id-id.yml` (Indonesian).
8. **Disciplined Engineering & Security Workflow:** Incorporate `obra/superpowers`, `DeadInternetStudios/100x-engineer-skill`, `cloudflare/security-audit-skill`, and `dembrandt/dembrandt` (+ `dembrandt-skills`).

### Non-Goals (v1)
- Embedded terminal emulator inside the GUI (connections launch in the user's external terminal).
- Cloud sync, team sharing, or remote credential servers.
- Built-in SFTP/SCP file transfer browser.
- Non-SSH protocols (RDP, VNC, Telnet, Mosh).
- A separate SQLite/JSON profile database duplicating `~/.ssh/config`.

### Anti-Goals
- Stripping, reformatting, or corrupting existing comments, wildcard `Host *` blocks, `Include` lines, or `Match` blocks in `~/.ssh/config`.
- Leaking plaintext passwords/passphrases in process command lines (`argv`), inherited environment variables, temp files on disk, crash dumps, or logs.
- Inline/hardcoded styling (`Color32::from_rgb(...)`, magic pixel paddings, inline `Visuals` mutations, raw `FontId::proportional(...)`) inside UI views.
- Shell command injection when invoking external terminals or `ssh`.
- Creating private SSH keys, backups, or vault files with world/group-readable permissions.

---

## 3. Constraints

- **Language & Runtime:** Pure Rust (no Electron, Tauri, WebView, or bundled Node/Python runtime in the shipped application).
- **Platforms:**
  - Linux (Wayland & X11)
  - macOS (Apple Silicon & Intel)
  - Windows 10/11 (requiring Windows OpenSSH >= 8.4 for `SSH_ASKPASS_REQUIRE`)
- **Single Source of Truth:** Profiles live exclusively in `~/.ssh/config` (`%USERPROFILE%\.ssh\config` on Windows).
- **Strict Styling Discipline:** Zero hardcoded/inline styling in UI views; all colors, typography, spacing, radii, sizing, and shadows come from externalized Ant Design token assets through a centralized theme & component layer.
- **Localization Files:** Translation strings stored strictly in `locales/Default.yml` (English) and `locales/id-id.yml` (Indonesian).

---

## 4. Approaches Considered

Non-pure-Rust options (e.g., Tauri/WebView) and frameworks requiring a separate markup DSL with dual GPL/commercial licensing (Slint) were excluded up front. Three pure-Rust GUI architectures were evaluated:

1. **`iced` (Elm Architecture — Model-View-Update):**
   - *Pros:* Strong compile-time state-machine separation, easy headless state testing, native desktop feel, supports `wgpu` and `tiny-skia` CPU fallback.
   - *Cons:* Higher boilerplate for dense form/table/raw-preview screens; Ant Design widget primitives must be built from scratch.
2. **`egui` / `eframe` (Immediate-Mode GUI) — Selected by User:**
   - *Pros:* Most mature cross-platform Rust desktop GUI ecosystem, rapid iteration for structured forms, filterable host lists, key tables, and raw config previews, lean binary footprint.
   - *Trade-offs & Mitigation:* `egui`'s default appearance looks like a developer tool and immediate-mode encourages inline `ui.visuals_mut()` or `Color32` tweaks. We explicitly mitigate both by: (a) extracting real Ant Design Light/Dark tokens via `dembrandt`, (b) centralizing all `egui::Style`/`Visuals` mapping inside `crates/app-ui/src/theme/`, (c) building a reusable `crates/app-ui/src/components/` library, and (d) enforcing an automated workspace test that fails if views contain hardcoded styling literals.
3. **`gpui` (Zed Engine):**
   - *Pros:* GPU-accelerated flexbox/CSS-like styling model closely matching web design systems.
   - *Cons:* Fast-changing API outside Zed, steeper cross-platform build friction, and stricter GPU requirements without lightweight CPU fallback.

---

## 5. Architecture & Module Design

The project is organized as a **Cargo workspace** with cleanly decoupled core crates (each testable headlessly without a display server) and a thin `eframe`/`egui` UI layer.

> Note: Design choices not explicitly specified by the user are marked **[Architect Call]** so they are easy to spot and review.

```text
connmgr/
├── Cargo.toml                  # Cargo workspace
├── locales/
│   ├── Default.yml             # English translations (default & fallback)
│   └── id-id.yml               # Indonesian translations
├── assets/
│   ├── fonts/                  # Bundled Inter / Noto Sans + JetBrains Mono (Architect Call)
│   └── tokens/
│       ├── ant-design.light.json
│       └── ant-design.dark.json
└── crates/
    ├── ssh-config-core/        # Lossless ~/.ssh/config CST parser, validator, atomic writer, backups
    ├── vault-core/             # Argon2id + XChaCha20-Poly1305 vault + optional OS keyring unlock
    ├── askpass-core/           # Local authenticated IPC + --launch-ssh & SSH_ASKPASS trampoline
    ├── ssh-keys-core/          # Pure-Rust SSH key inspection, generation, & strict OS ACLs
    ├── terminal-launcher/      # OS terminal auto-detection, presets, & injection-safe spawning
    ├── design-tokens/          # Typed Ant Design token loader & schema
    ├── i18n-core/              # YAML locale loader, dot-key lookup, {var} interpolation, fallback
    └── app-ui/                 # Binary entry point, theme/, components/, views/, settings.toml
```

### 5.1 `crates/ssh-config-core` — Lossless `~/.ssh/config` Engine
- **Path resolution:** Defaults to `$HOME/.ssh/config` (Unix) / `%USERPROFILE%\.ssh\config` (Windows), overridable in `settings.toml` (`ssh_config_path`) for custom setups and automated tests.
- **Concrete Syntax Tree (CST) Parser & Serializer:**
  - Represents the file as a sequence of trivia/directive nodes (`Comment`, `BlankLine`, `GlobalDirective`, `HostBlock`, `MatchBlock`, `IncludeDirective`) storing original raw text, leading indentation, inline comments, and line-ending style (`\n` vs `\r\n`).
  - **Direct `~/.ssh/config` scope:** `IncludeDirective` nodes are preserved verbatim as opaque nodes without parsing or modifying external included files; `connmgr` manages `Host` blocks directly inside `~/.ssh/config` (per user requirement).
  - **Round-trip invariant:** Parsing a file and serializing without edits produces **byte-for-byte identical output**.
  - `Host` blocks with multiple patterns (e.g., `Host web-1 web-1.prod`) are preserved; GUI displays the primary alias cleanly while allowing pattern editing and flagging wildcard blocks (`Host *`) as global/template profiles so users do not accidentally launch `ssh *`.
  - Unknown or advanced OpenSSH directives remain intact and are editable via the "Custom Directives" list or preserved verbatim.
- **Editable Parameters in Structured Form:**
  - *Basic:* `Host` (alias), `HostName`, `User`, `Port`, `IdentityFile`, `IdentitiesOnly`.
  - *Network & Forwarding:* `ProxyJump`, `ProxyCommand`, `LocalForward`, `RemoteForward`, `DynamicForward`, `ForwardAgent`, `ServerAliveInterval`, `ServerAliveCountMax`, `ConnectTimeout`, `Compression`.
  - *Custom Directives:* Key-value list for any valid OpenSSH option.
  - *Live Raw Preview:* Read-only syntax-highlighted/monospaced preview of the resulting `Host` block before saving.
- **Pre-write Validation:**
  - Rejects `\r`, `\n`, `\0`, or control characters in directive keys/values to prevent directive injection.
  - Rejects `Host` aliases starting with `-` (argument injection defense) or containing invalid whitespace/control characters when single-alias.
  - Validates `Port` (`1..=65535`), numeric intervals/timeouts, and forwarding syntax (`[bind_addr:]port:host:hostport` / SOCKS port).
  - Warns on duplicate `Host` aliases.
- **Atomic Write, Permissions & Rolling Backups [Architect Call]:**
  - Detects external modifications by comparing file `(mtime, sha256)` captured at load time against current disk state before writing; on mismatch, opens a **Conflict Dialog** (Reload from disk / Overwrite / Cancel).
  - Before overwriting an existing config, saves a timestamped backup in `~/.ssh/.connmgr-backups/` (directory `0700`, files `0600` on Unix; owner-only DACL on Windows), retaining the **last 20 backups** [Architect Call].
  - Writes to a sibling temporary file with `0600` permissions (Unix) / owner-only ACL (Windows), calls `sync_all()`, and atomically renames over `~/.ssh/config`.

### 5.2 `crates/vault-core` — Hybrid Encrypted Vault
- **Scope:** Stores **only** secrets that `~/.ssh/config` cannot hold:
  - `host_passwords: BTreeMap<String, SecretString>` (keyed by canonical `Host` alias)
  - `key_passphrases: BTreeMap<String, SecretString>` (keyed by canonicalized private key path)
- **Storage & Cryptography [Architect Call]:**
  - Vault file stored in OS app-data directory via `directories::ProjectDirs` (`vault.cmv`).
  - Binary header + authenticated payload:
    - Magic bytes (`CMVAULT1`), format version, Argon2id parameters (`m_cost >= 65536` KiB, `t_cost >= 3`, `p_cost >= 1`, 32-byte random salt), 24-byte random nonce.
    - Symmetric encryption: `XChaCha20-Poly1305` with the serialized header bound as Associated Authenticated Data (AAD).
    - Key wrapping / memory hygiene: Master key and decrypted secrets held in `zeroize::Zeroizing` / `secrecy::SecretString`, zeroed on lock or drop; vault file written atomically with `0600` / owner-only ACL.
- **Unlock, Startup Login Gate & Hybrid OS Keyring Mode:**
  - **Startup Master Password Gate (User Decision):** Every time `connmgr` starts, it presents a Master Password login screen (or a First-Time Vault Setup screen on initial launch) before entering the main workspace. If the user has opted into OS Keyring unlock in Settings ("Remember vault unlock in OS Keyring") and the keyring retrieval succeeds, startup unlocks automatically; otherwise it falls back cleanly to the Master Password login screen.
  - **Full Payload Encryption (No Plaintext Index):** Because the vault is always unlocked while the workspace is active, `vault.cmv` keeps **all** `Host` aliases, private key paths, passwords, and passphrases strictly encrypted inside the `XChaCha20-Poly1305` payload (no plaintext alias index in the header), while sidebar vault indicators, Connect, Rename, and Delete always operate with full knowledge of stored secrets.
  - **Auto-lock [Architect Call]:** Configurable inactivity timeout (default **15 minutes**) plus an explicit "Lock Vault" action in the top bar. Locking manually or via timeout zeroes all in-memory secrets and returns the UI to the Master Password lock screen.
- **Profile Rename Sync:** Renaming a `Host` alias in the GUI automatically migrates its stored password key in the unlocked vault.

### 5.3 `crates/askpass-core` — Companion CLI Trampoline & `SSH_ASKPASS` IPC [Architect Call]
Passing secrets via CLI flags (`sshpass`), environment variables (`SSHPASS`), or temp files leaks credentials via `/proc/<pid>/cmdline`, `ps`, or disk, and single-instance terminal daemons (`gnome-terminal`, `wt.exe`, `Terminal.app`, `iTerm2`) often strip custom environment variables from spawned shells. Additionally, on Windows a GUI binary (`#![windows_subsystem = "windows"]`) does not inherit or wait on a parent terminal's ConPTY console cleanly. Therefore, the Cargo workspace builds a small, pure-Rust console-subsystem companion binary **`connmgr-helper`** next to the `connmgr` GUI binary **[Architect Call]**:

1. **Two Clean Binaries in One Workspace:**
   - `connmgr` — Desktop GUI (`windows_subsystem = "windows"` on Windows so launching the app never flashes a console window).
   - `connmgr-helper` — Lightweight console-subsystem CLI helper invoked inside the external terminal (`connmgr-helper --launch-ssh <session_id>`) and by OpenSSH as `$SSH_ASKPASS <prompt>` (when `CONNMGR_ASKPASS_SESSION` is set).
2. **Two-Stage Authenticated Local IPC [Architect Call]:**
   - When the user clicks **Connect** in the GUI, `askpass-core` generates a cryptographically random alphanumeric `session_id` (`[A-Za-z0-9_-]{32}`) and a separate random `askpass_token`, and binds an authenticated local IPC endpoint:
     - *Stage 1 — Launch Pickup TTL (30 seconds):* `connmgr-helper --launch-ssh <session_id>` must claim the launch descriptor within 30 seconds.
     - *Stage 2 — Session-Scoped Auth Lifetime (5 minutes / until exit) [Architect Call]:* Once claimed, the IPC channel stays open until `connmgr-helper` signals that `ssh` has exited or completed authentication (capped by a generous 5-minute auth/handshake timeout), supporting slow `ProxyJump` chains and interactive user prompts without premature expiry.
     - *Linux / macOS:* Unix Domain Socket in `$XDG_RUNTIME_DIR` (or `0700` user temp dir) with `0600` socket permissions + peer UID verification (`SO_PEERCRED` on Linux, `getpeereid`/`LOCAL_PEERCRED` on macOS).
     - *Windows:* Named Pipe (`\\.\pipe\connmgr-<pid>-<rand>`) created with a security descriptor granting access **only to the current user's SID**.
3. **External Terminal Invocation (Injection-Free):**
   - The external terminal is NEVER given user-controlled hostnames, flags, or secrets. It is only asked to execute:
     `<absolute-connmgr-helper-exe-path> --launch-ssh <session_id>`
4. **SSH Execution, Vault Delivery & Interactive GUI Modal Fallback (User Decision):**
   - `connmgr-helper --launch-ssh <session_id>` connects to the local IPC server, fetches the launch descriptor `{ host_alias, ssh_config_path, has_host_password, has_key_passphrase, askpass_token, ssh_binary }`, and immediately spawns `ssh` via `std::process::Command` with an explicit argument array (`["-F", <ssh_config_path>, "--", <host_alias>]`, omitting `-F` when using default `~/.ssh/config`) — no shell involved. After `ssh` exits, `connmgr-helper` notifies the IPC server so the session closes cleanly.
   - Only if a stored password or key passphrase exists in the unlocked vault for this launch does the trampoline set on the `ssh` child process:
     - `SSH_ASKPASS=<connmgr-helper-exe>`
     - `SSH_ASKPASS_REQUIRE=force` (supported on OpenSSH >= 8.4 across Linux, macOS, and Windows)
     - `CONNMGR_ASKPASS_SESSION=<askpass_token>`
     - `CONNMGR_IPC_ADDR=<ipc-addr>`
     - (On Linux/macOS if `DISPLAY` is empty on Wayland/SSH, ensures `SSH_ASKPASS_REQUIRE=force` avoids X11 display dependency.)
   - If NO secret is stored in the vault for that host/key, `SSH_ASKPASS_REQUIRE=force` is **not** set, allowing normal `ssh-agent` and interactive terminal prompts to work seamlessly.
   - When `ssh` calls `$SSH_ASKPASS "<prompt>"`:
     - `connmgr-helper` checks whether `<prompt>` matches an unused stored secret (key passphrase `"Enter passphrase for key ..."` vs host password prompt, capped at 1 automatic try per stored secret so incorrect credentials never loop).
     - **Interactive GUI Modal Fallback (User Decision):** For any prompt that does not match an unused vault secret — including first-time host-key verification (`yes/no/[fingerprint]`), 2FA/OTP challenges, unstored `ProxyJump` hop credentials, or retry after a wrong stored password — `connmgr-helper` forwards the prompt over IPC to the `connmgr` GUI, which presents a queued interactive Ant Design modal and returns the user's response (or cancel/abort). `connmgr-helper` writes the response + `\n` to `stdout` (or exits non-zero on cancel), zeroes its buffers, and exits.

### 5.4 `crates/ssh-keys-core` — Pure-Rust SSH Key Manager
- Uses pure-Rust `ssh-key` crate (with `rand_core` CSPRNG, no external `ssh-keygen` dependency required for core operations).
- **Discovery & Inspection:** Scans `~/.ssh/` for private/public key pairs (`id_ed25519`, `id_rsa`, `id_ecdsa`, plus any key referenced by `IdentityFile` in `~/.ssh/config`). Extracts:
  - Algorithm (`Ed25519`, `RSA`, `ECDSA`, etc.) and key size/bits
  - `SHA256:...` fingerprint
  - Comment and encrypted/passphrase-protected status
  - Cross-reference list of `~/.ssh/config` `Host` entries referencing this key
- **Key Generation:**
  - Algorithms: `Ed25519` (default), `RSA (4096-bit)`, `ECDSA (P-256 / P-384)`.
  - Optional comment, custom filename in `~/.ssh/`, optional passphrase encryption (AES-256-CTR + bcrypt-pbkdf OpenSSH private key format), and optional checkbox **"Save passphrase to Vault"**.
  - Refuses overwrite unless user explicitly confirms; writes atomically.
- **Strict OS Permissions Enforcement:**
  - Ensures `~/.ssh` directory exists with `0700` (Unix) / owner-only DACL (Windows).
  - Private keys created atomically with `0600` (`OpenOptionsExt::mode(0o600)` on Unix) and owner-only DACL (`SetNamedSecurityInfoW` via `windows-sys` on Windows). Public keys `.pub` set to `0644`.
  - Shows a visual warning badge + one-click "Fix Permissions" button if an existing private key has overly permissive permissions.
- **Copy & Delete:** One-click copy `.pub` key to clipboard; delete key pair with explicit warning listing any `Host` profiles still referencing it.

### 5.5 `crates/terminal-launcher` — Multiplatform Terminal Launcher
- **Installed Terminal Detection (`detect_installed`) & Auto-Detection Order:**
  - **Linux:** `$TERMINAL` (resolved securely as executable name/path, never shell-evaluated) → `ghostty` → `kitty` → `alacritty` → `wezterm` → `gnome-terminal` → `kgx` (GNOME Console) → `ptyxis` → `konsole` → `xfce4-terminal` → `foot` → `tilix` → `terminator` → `xterm`.
  - **macOS:** `Terminal.app` (default), with built-in presets for `iTerm2`, `Ghostty`, `WezTerm`, `Alacritty`, `Kitty`, `Warp`. Invoked via `osascript` using `on run argv` so the executable path and `session_id` are passed as positional AppleScript arguments rather than string-interpolated.
  - **Windows:** `wt.exe` (Windows Terminal) → `pwsh.exe` → `powershell.exe` → `cmd.exe`.
  - `TerminalLauncher::detect_installed()` returns ONLY terminals actually detected on the current system in priority order, paired with their resolved executable/application path (`DetectedTerminal { preset, display_name, executable_path }`).
- **Default Terminal Selection & Custom Terminal Setting:** Users can keep `Auto` (uses top detected terminal), pick any **detected installed terminal** from the system as their persisted default terminal (with a warning if a previously saved preset is no longer installed), or configure a custom executable path + argument template (stored as an argument array where `{exe}` and `{args...}` are substituted directly into `Command::args` without invoking `sh -c` or `cmd /c`).
- **Pre-flight Validation:** Before launching, verifies `ssh` exists on `PATH` (or configured path), checks target terminal availability, and surfaces actionable translated errors in an Ant Design alert/modal if missing.

### 5.6 `crates/design-tokens` & `crates/app-ui/src/theme/` — Zero-Hardcoded-Styling Ant Design System
- **Token Extraction Workflow (`dembrandt`):**
  - During development, `dembrandt` CLI extracts real design tokens from `https://ant.design` (light & dark modes) and outputs normalized JSON files committed to `assets/tokens/ant-design.light.json` and `assets/tokens/ant-design.dark.json`.
- **Typed Token Schema (`crates/design-tokens`):**
  - `ColorTokens`: `bg_base`, `bg_container`, `bg_elevated`, `bg_layout`, `bg_spotlight`, `text_primary`, `text_secondary`, `text_tertiary`, `text_disabled`, `border_base`, `border_secondary`, `primary`, `primary_hover`, `primary_active`, `primary_bg`, `success`, `success_bg`, `warning`, `warning_bg`, `error`, `error_bg`, `info`, `info_bg`.
  - `TypographyTokens`: `font_family_sans`, `font_family_mono`, `size_xs`, `size_sm`, `size_base`, `size_lg`, `size_xl`, `size_h1`, `line_height`.
  - `SpacingTokens`: `xxs`, `xs`, `sm`, `md`, `lg`, `xl`, `xxl`.
  - `RadiusTokens`: `xs`, `sm`, `md`, `lg`.
  - `SizingTokens`: `control_sm`, `control_md`, `control_lg`, `sidebar_width`, `topbar_height`, `modal_width_sm`, `modal_width_md`.
  - `ShadowTokens`: `card_stroke_width`, `focus_ring_width`, `elevation_alpha`.
- **Strict Centralization Rule:**
  - `assets/tokens/*.json` are embedded via `include_str!` (with optional runtime user override path if desired later).
  - `crates/app-ui/src/theme/` is the **only** module permitted to construct `egui::Color32`, `egui::Visuals`, `egui::Style`, `egui::Stroke`, `egui::CornerRadius`, or `egui::FontId` from `DesignTokens`.
  - **Bundled Fonts [Architect Call]:** Embeds open-licensed sans (`Inter` or `Noto Sans`) and monospace (`JetBrains Mono`) fonts into `assets/fonts/` so typography renders identically across Linux, macOS, and Windows.
  - **ThemeMode:** `System` (default, using `dark-light` crate to follow OS dark/light preference), `Light`, `Dark` — switchable live in Settings or top bar without restart.
  - **Automated Hygiene Gate:** A workspace integration test parses `crates/app-ui/src/views/**/*.rs` and fails CI/`cargo test` if any view file uses `Color32::from_`, `Visuals::`, `FontId::`, `Margin::same`, or raw pixel/hex styling calls directly instead of `theme` tokens and `components/`.

### 5.7 `crates/i18n-core` — Multilanguage YAML Localization
- **Files at repository root:**
  - `locales/Default.yml` (English — default and fallback locale)
  - `locales/id-id.yml` (Bahasa Indonesia)
- **Capabilities:**
  - Embedded at compile time via `include_str!` (with optional runtime check for adjacent `locales/` directory for live translation overrides/testing).
  - Nested YAML hierarchy flattened into dot-separated keys (e.g., `nav.connections`, `profile.form.hostname`, `vault.unlock.prompt`, `errors.ssh_not_found`).
  - Named placeholder interpolation (`{host}`, `{count}`, `{path}`).
  - Fallback chain: `selected_locale -> Default.yml -> raw key`.
  - **Automated Parity Test:** Unit test verifies `locales/Default.yml` and `locales/id-id.yml` parse cleanly, contain identical key sets, and preserve identical `{placeholder}` variable sets for every key.

### 5.8 `crates/app-ui` — UI Structure & UX Flows
Guided by Ant Design layout principles and `dembrandt-skills` UX heuristics:

```text
+-------------------------------------------------------------------------+
| [Logo] connmgr   [Connections] [SSH Keys]     [Search Ctrl+K] [Lock][⚙] |
+----------------------+--------------------------------------------------+
| Profiles             | web-prod-01                        [Connect ▶]   |
| [+ New Profile]      |--------------------------------------------------|
|                      | (Basic) (Network & Tunnel) (Custom) (Raw Config) |
| > prod-web-01        |                                                  |
|   ubuntu@10.0.1.12   |  Alias (Host) *    [ web-prod-01               ] |
|                      |  HostName *        [ 10.0.1.12                 ] |
|   db-staging         |  User              [ ubuntu                    ] |
|   admin@10.0.2.5     |  Port              [ 22                        ] |
|                      |  Identity File     [ ~/.ssh/id_ed25519     ▾ ] |
|   bastion-eu         |  IdentitiesOnly    [x]                           |
|   ops@bastion.ex.com |                                                  |
|                      |  Vault Password    [ •••••••••• ] [Reveal][Clear]|
|                      |                                                  |
|                      |  [Duplicate] [Delete]       [Discard] [Save ✓]   |
+----------------------+--------------------------------------------------+
```

- **Startup Login / Lock Screen:** Shown on app startup (when OS Keyring auto-unlock is disabled or unavailable), on first-time Vault Setup, and after manual Lock or inactivity auto-lock. Blocks access to profiles/keys until unlocked.
- **Top Header Bar:** App navigation tabs (`Connections`, `SSH Keys`), quick search input (`Ctrl/Cmd+K`), Vault status badge (`Unlocked` with explicit `Lock Vault` button), quick Theme/Language or Settings modal trigger.
- **Interactive SSH Prompt Modal:** Queued Ant Design dialog invoked when `connmgr-helper` forwards a non-vault SSH prompt over IPC (confirmation buttons for host-key `yes/no`, masked password input for password/passphrase retries or jump-host prompts, plain input for OTP/2FA).
- **Connections Workspace (Master-Detail):**
  - *Left Sidebar:* Filterable profile list (matches alias, hostname, user), subtle indicators for key-auth vs vault-password-stored, wildcard/template badge, and `+ New Profile` button.
  - *Right Detail Pane:* Header with alias summary + prominent primary `Connect` button (`Enter` / click) + contextual action menu (`Duplicate`, `Delete`). Tabbed editor:
    1. **Basic:** `Host`, `HostName`, `User`, `Port`, `IdentityFile` (picker populated from `ssh-keys-core` + browse), `IdentitiesOnly`, and Vault Password field (masked with reveal toggle, stored only in `vault-core`).
    2. **Network & Forwarding:** `ProxyJump`, `ProxyCommand`, `ForwardAgent`, `ServerAliveInterval`, `ServerAliveCountMax`, `ConnectTimeout`, `Compression`, plus structured list editors for `LocalForward`, `RemoteForward`, `DynamicForward`.
    3. **Custom Directives:** Add/edit/reorder arbitrary key-value OpenSSH directives for the block.
    4. **Raw Config Preview:** Live read-only monospace preview of the serialized `Host` block (and option to view full `~/.ssh/config` diff before saving).
  - Unsaved-changes guard when switching profiles or closing.
- **SSH Keys Workspace:**
  - Table/card list of discovered keys in `~/.ssh/` showing name, algorithm/bits, SHA-256 fingerprint, encrypted badge, permission status badge (with one-click fix if unsafe), and linked profiles count.
  - Actions: `Generate New Key` modal (`Ed25519` / `RSA-4096` / `ECDSA`, optional passphrase + save passphrase to vault), `Copy Public Key`, `View Public Key`, `Set/Update Passphrase in Vault`, `Delete Key` (with linked-host warning).
- **Settings Modal:**
  - Theme Mode (`System` / `Light` / `Dark`)
  - Language (`English (Default)` / `Bahasa Indonesia`)
  - Terminal Launcher (`Auto` / detected installed terminals cached on modal open with resolved executable path & manual **Rescan** button + missing-preset warning / `Custom` command + args)
  - Vault Settings (Enable/Change Master Password, Auto-lock timeout, Opt-in OS Keyring unlock toggle)
  - `~/.ssh/config` Path & Backups viewer/restore trigger
- **App Preferences (`settings.toml`):** Stored in OS config dir (`directories::ProjectDirs`), containing *only* UI preferences (`theme_mode`, `locale`, `terminal`, `vault_autolock_minutes`, `use_os_keyring`, optional `ssh_config_path`) — never SSH profiles or credentials.

---

## 6. Tooling, Skills & Verification Strategy

All four requested repositories/skills play a distinct, concrete role during implementation (after design approval):

1. **`obra/superpowers`:**
   - Drives design -> `superpowers:writing-plans` -> TDD red-green-refactor -> `superpowers:verification-before-completion`.
2. **`DeadInternetStudios/100x-engineer-skill`:**
   - Installed into `.agents/skills/` during implementation setup.
   - Guides building the workspace in isolated, verifiable blocks (`ssh-config-core`, `vault-core`, `askpass-core`, `ssh-keys-core`, `terminal-launcher`, `design-tokens`, `i18n-core`, `app-ui`) with explicit property tests and independent read-only verification per block.
3. **`dembrandt/dembrandt` (+ `dembrandt/dembrandt-skills`):**
   - Run `dembrandt` against `https://ant.design` (light and dark modes) to extract real design tokens into `assets/tokens/ant-design.light.json` and `assets/tokens/ant-design.dark.json`.
   - Apply `dembrandt-skills` UX heuristics (visual hierarchy, form clarity, accessibility/contrast, dense operational layout) when designing `components/` and `views/`.
4. **`cloudflare/security-audit-skill`:**
   - Installed into `.agents/skills/` during implementation setup.
   - Executed as a dedicated 6-stage security audit gate over the completed codebase before release/completion, specifically auditing:
     - Vault cryptography, KDF parameters, AAD binding, key zeroization, and Keyring fallback (`vault-core`).
     - IPC socket/pipe permissions, peer UID/SID authentication, single-use askpass tokens, and prompt matching (`askpass-core`).
     - Terminal argument passing and AppleScript/Windows quoting against command injection (`terminal-launcher`).
     - SSH config directive injection, path traversal, atomic writes, and backup permissions (`ssh-config-core`).
     - Private key generation permissions/ACLs (`ssh-keys-core`).

### Verification Gates
- `cargo test --workspace`: unit + property/round-trip tests for all core crates, i18n key/placeholder parity test, and the automated zero-inline-styling check on `views/`.
- `cargo clippy --workspace --all-targets -- -D warnings` & `cargo fmt --check`.
- Headless integration test of `--launch-ssh` + mock `ssh` + `SSH_ASKPASS` IPC round-trip.
- Cross-compilation / target check (`cargo check` for Linux, Windows, macOS targets where toolchains permit) + local live GUI launch verification on Linux Wayland/X11.
- Full `cloudflare/security-audit-skill` report with zero unresolved Critical/High findings.

---

## 7. Summary of Architect Calls (For User Review)

The following implementation details were chosen as sensible defaults where not specified by the user and can be adjusted before planning:
1. **Binary & Workspace Name:** `connmgr` (reversible before release).
2. **Vault Cryptography:** `Argon2id` (`>= 64 MiB`, `t >= 3`) + `XChaCha20-Poly1305` with AAD-bound header and `zeroize`/`secrecy` memory hygiene; default **15-minute** auto-lock timeout.
3. **Password Delivery Mechanism:** Workspace binaries `connmgr` (GUI, `windows_subsystem = "windows"` on Windows) + `connmgr-helper` (lightweight console-subsystem trampoline for `--launch-ssh <session_id>` and `$SSH_ASKPASS`) communicating over a peer-authenticated local Unix socket / Windows Named Pipe with a two-stage IPC lifetime (**30-second** launch pickup TTL and **5-minute** session-scoped auth/handshake timeout) to supply `SSH_ASKPASS` + `SSH_ASKPASS_REQUIRE=force` and forward interactive non-vault prompts to the GUI modal.
4. **Backup Policy:** Rolling backups stored in `~/.ssh/.connmgr-backups/` (`0700`/`0600`), retaining the **last 20 backups**.
5. **Typography Assets:** Bundling open-licensed sans (`Inter`/`Noto Sans`) and monospace (`JetBrains Mono`) fonts in `assets/fonts/` for deterministic cross-OS Ant Design rendering.
6. **Style Hygiene Enforcement:** Automated test failing the build if `views/**/*.rs` contains hardcoded colors, fonts, or `Visuals` overrides.

---

## 8. What's Left to the Builder

- Pinning exact compatible crate versions in `Cargo.toml` (e.g., `eframe`/`egui`, `argon2`, `chacha20poly1305`, `ssh-key`, `keyring`, `dark-light`, `serde_yaml`, `zeroize`, `secrecy`, `directories`, `windows-sys`).
- Internal file/module breakdown within each crate and exact helper trait designs.
- Additional keyboard shortcuts beyond `Ctrl/Cmd+K` (search) and `Ctrl/Cmd+S` (save).
- Exact normalization script mapping `dembrandt` raw CLI output into `assets/tokens/ant-design.{light,dark}.json`.
