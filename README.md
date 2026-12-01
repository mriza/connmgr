# connmgr

Cross-platform desktop SSH connection manager built with Rust and [`egui`](https://github.com/emilk/egui) / `eframe` using Ant Design design tokens. `connmgr` edits `~/.ssh/config` directly without maintaining a separate host database.

## Implemented Features

- **Lossless `~/.ssh/config` Editing**: Parses and updates host entries while preserving existing comments, formatting, indentation, `Match` / `Include` blocks, and unknown directives. Uses atomic file writes, external-modification conflict detection, and rotating backups.
- **Encrypted Local Credential Vault**: Stores host passwords and SSH key passphrases using `Argon2id` + `XChaCha20-Poly1305`, unlocked at startup with your Master Password, with optional OS keyring unlock and inactivity auto-lock.
- **SSH Key Manager**: Discovers keys in `~/.ssh`, generates `Ed25519`, `RSA`, and `ECDSA` key pairs, optionally stores passphrases in the vault, and copies public keys.
- **External Terminal Launcher & Interactive `SSH_ASKPASS`**: Detects installed system terminals, allows selecting a default terminal in Settings, launches `connmgr-helper` safely (including space-free runtime symlink handling and keeping terminals open on error), and forwards interactive SSH prompts (`password`, passphrase, confirmation) to GUI modals.
- **Theme & Localization**: Supports Light, Dark, and System theme modes with multilingual UI strings in [`locales/Default.yml`](locales/Default.yml) (English) and [`locales/id-id.yml`](locales/id-id.yml) (Indonesian).

## Workspace Layout

- `crates/app-ui`: Desktop GUI (`connmgr` binary), Ant Design-styled views/components, state management, and settings.
- `crates/ssh-config-core`: Lossless `~/.ssh/config` parser, validator, atomic store, and backup rotation.
- `crates/vault-core`: Encrypted credential vault (`Argon2id` + `XChaCha20-Poly1305`) and OS keyring integration.
- `crates/ssh-keys-core`: SSH key discovery, generation, and permission checks.
- `crates/askpass-core`: IPC server and `connmgr-helper` binary for `SSH_ASKPASS` and terminal session bridging.
- `crates/terminal-launcher`: Installed terminal detection and shell-free command building/spawning.
- `crates/design-tokens`: Light and dark Ant Design token schemas and loaders.
- `crates/i18n-core`: YAML-backed localization catalog (`locales/Default.yml`, `locales/id-id.yml`).
- `locales/` & `assets/`: Translation files, fonts, and design tokens.

## Build & Run from Source

### Linux Development Dependencies

On Debian/Ubuntu, install the required system development packages before building:

```bash
sudo apt-get update
sudo apt-get install -y \
  pkg-config \
  libdbus-1-dev \
  libfontconfig1-dev \
  libxkbcommon-dev \
  libwayland-dev \
  libxcb-render0-dev \
  libxcb-shape0-dev \
  libxcb-xfixes0-dev \
  libgtk-3-dev
```

### Build and Run

```bash
cargo build --release --workspace --locked
./target/release/connmgr
```

> **Note:** Keep `connmgr-helper` (`connmgr-helper.exe` on Windows) in the same directory as `connmgr` so external terminal launching and `SSH_ASKPASS` work properly.

## Release & CI/CD

Pushing a version tag matching `v*` triggers the GitHub Actions workflow in [`.github/workflows/release.yml`](.github/workflows/release.yml):

```bash
git tag v0.1.0
git push origin v0.1.0
```

The workflow builds release binaries for Linux (`x86_64`), Windows (`x86_64`, verified as GUI subsystem with no console window on startup), and macOS (`aarch64` & `x86_64`), packages them as `.tar.gz` / `.zip` archives alongside `README.md` and `SHA256SUMS.txt`, and publishes them on the GitHub Releases page.

## Future Work / Roadmap

- **Additional Remote Protocols**: Extend connection profiles and launcher support beyond SSH to handle other protocols such as **VNC**, **RDP**, and similar remote desktop or remote access protocols.
- **System VPN Profile Integration**: Detect and invoke/manage VPN profiles already installed on the system (including optional auto-connect before launching a host session), supporting:
  - **OpenVPN**
  - **WireGuard**
  - **MikroTik Back To Home (BTH)**
  - **Cloudflare Zero Trust** (WARP / `cloudflared`)
  - Other system-installed VPN providers and OS-native VPN profiles.
