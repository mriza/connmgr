//! Ant Design-styled egui/eframe desktop UI for `connmgr`.

pub mod components;
pub mod settings;
pub mod state;
pub mod theme;
pub mod views;

use crate::state::{AppPaths, AppState};
use crate::theme::AntTheme;

/// Top-level `eframe::App` shell binding [`AppState`] and [`AntTheme`].
pub struct ConnmgrApp {
    pub state: AppState,
    pub theme: AntTheme,
}

impl ConnmgrApp {
    /// Creates a new [`ConnmgrApp`] initialized with the user's configuration, vault, and theme.
    pub fn new(cc: &eframe::CreationContext<'_>, paths: AppPaths) -> Self {
        AntTheme::install_fonts(&cc.egui_ctx);
        let state = AppState::new(paths);
        let theme = AntTheme::apply(&cc.egui_ctx, state.settings.theme_mode);
        Self { state, theme }
    }

    /// Drives a single frame of UI rendering and theme synchronization.
    pub fn render_frame(&mut self, ui: &mut egui::Ui) {
        if self.state.theme_dirty {
            self.theme = AntTheme::apply(ui.ctx(), self.state.settings.theme_mode);
            self.state.theme_dirty = false;
        }
        views::render_app(ui, &self.theme, &mut self.state);
    }
}

impl eframe::App for ConnmgrApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_frame(ui);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use askpass_core::{InteractivePromptKind, InteractivePromptRequest};
    use ssh_keys_core::{GenerateKeyRequest, KeyAlgorithm, SshKeyManager};

    use crate::settings::ThemeMode;
    use crate::state::{ActiveTab, AppPaths, AppState, AuthGateState, ProfileEditorTab};
    use crate::theme::AntTheme;
    use crate::views;

    fn temp_ui_paths(tag: &str) -> (PathBuf, AppPaths) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "connmgr-ui-smoke-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let ssh_dir = root.join(".ssh");
        fs::create_dir_all(&ssh_dir).expect("create ssh dir");
        let paths = AppPaths {
            settings_path: root.join("settings.toml"),
            vault_path: root.join("vault.cmv"),
            ssh_dir: ssh_dir.clone(),
            default_ssh_config_path: ssh_dir.join("config"),
        };
        (root, paths)
    }

    #[test]
    fn views_render_all_workspaces_and_modals_without_panic() {
        let (root, paths) = temp_ui_paths("all-views");
        SshKeyManager::generate(&GenerateKeyRequest {
            ssh_dir: paths.ssh_dir.clone(),
            filename: "id_ed25519_test".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "test@connmgr".to_owned(),
            passphrase: None,
            overwrite: false,
        })
        .expect("generate test key");

        let t0 = Instant::now();
        let mut state = AppState::new(paths);
        assert_eq!(state.auth_gate(), Some(AuthGateState::FirstTimeSetup));

        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);

        // 1. First-time setup screen
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            views::render_app(ui, &theme, &mut state);
        });
        out.textures_delta.clear();

        // 2. Setup + lock -> Locked screen
        state
            .setup_vault("master-pass-123", "master-pass-123", false, t0)
            .expect("setup");
        state.lock_vault_manually();
        assert_eq!(state.auth_gate(), Some(AuthGateState::Locked));
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            views::render_app(ui, &theme, &mut state);
        });
        out.textures_delta.clear();

        // 3. Unlock -> Connections workspace + Settings + Prompt modal
        state.unlock_vault("master-pass-123", t0).expect("unlock");
        state.start_new_profile();
        if let Some(ed) = &mut state.editor {
            ed.patterns_text = "bastion".to_owned();
            ed.hostname = "10.0.0.1".to_owned();
            ed.proxy_command = "ssh -W %h:%p jump".to_owned();
        }
        state.save_editor_profile(false).expect("save profile");

        let (tx, _rx) = mpsc::sync_channel(1);
        state.push_prompt(InteractivePromptRequest {
            kind: InteractivePromptKind::HostKeyConfirm,
            prompt_text: "The authenticity of host '10.0.0.1' can't be established.".to_owned(),
            reply_tx: tx,
        });

        let dark_theme = AntTheme::apply(&ctx, ThemeMode::Dark);
        state.editor_tab = ProfileEditorTab::Network;
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            views::render_app(ui, &dark_theme, &mut state);
        });
        let has_proxy_cmd = out.shapes.iter().any(|cs| {
            matches!(
                &cs.shape,
                egui::Shape::Text(t) if t.galley.text().contains("ProxyCommand")
            )
        });
        assert!(
            has_proxy_cmd,
            "Network tab should render ProxyCommand label"
        );
        out.textures_delta.clear();

        // 4. SSH Keys workspace + Settings modal
        state.cancel_active_prompt();
        state.active_tab = ActiveTab::SshKeys;
        state.open_settings_modal();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            views::render_app(ui, &dark_theme, &mut state);
        });
        out.textures_delta.clear();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn narrow_860px_viewport_renders_header_and_detail_actions_without_clipping() {
        let (root, paths) = temp_ui_paths("narrow-860");
        let t0 = Instant::now();
        let mut state = AppState::new(paths);
        state
            .setup_vault("master-pass-123", "master-pass-123", false, t0)
            .expect("setup");

        state.start_new_profile();
        if let Some(ed) = &mut state.editor {
            ed.patterns_text = "prod-bastion-very-long-alias".to_owned();
            ed.hostname = "10.0.1.10".to_owned();
        }
        state.save_editor_profile(false).expect("save profile");

        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);

        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::Vec2::new(860.0, 560.0),
            )),
            ..Default::default()
        };

        let mut out = ctx.run_ui(raw, |ui| {
            views::render_app(ui, &theme, &mut state);
        });
        out.textures_delta.clear();

        for target_text in ["Settings", "Lock Vault", "Delete", "Connect"] {
            let text_shape = out.shapes.iter().find_map(|cs| match &cs.shape {
                egui::Shape::Text(t) if t.galley.text() == target_text => {
                    Some((t.pos.x, t.pos.x + t.galley.size().x))
                }
                _ => None,
            });
            let (left, right) = text_shape.unwrap_or_else(|| {
                panic!("expected `{target_text}` label in 860px frame");
            });
            assert!(
                left >= 0.0 && right <= 860.0,
                "`{target_text}` clipped outside 860px viewport: [{left}, {right}]"
            );
        }

        // Also render Settings modal with a missing saved terminal preset warning.
        state.open_settings_modal();
        state.settings_modal.detected_terminals.clear();
        state.set_terminal_config(terminal_launcher::TerminalConfig::Preset(
            terminal_launcher::TerminalPreset::Ptyxis,
        ));
        let raw_modal = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::Vec2::new(1180.0, 760.0),
            )),
            ..Default::default()
        };
        let mut out_modal = ctx.run_ui(raw_modal.clone(), |ui| {
            views::render_app(ui, &theme, &mut state);
        });
        out_modal.textures_delta.clear();
        out_modal = ctx.run_ui(raw_modal, |ui| {
            views::render_app(ui, &theme, &mut state);
        });
        out_modal.textures_delta.clear();
        let has_missing_warn = out_modal.shapes.iter().any(|cs| {
            matches!(
                &cs.shape,
                egui::Shape::Text(t) if t.galley.text().contains("Ptyxis")
            )
        });
        assert!(
            has_missing_warn,
            "Settings modal should render missing saved preset warning"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
