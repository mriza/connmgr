//! Ant Design views for `connmgr`.

pub mod conflict_modal;
pub mod connections;
pub mod header;
pub mod login;
pub mod prompt_modal;
pub mod settings_modal;
pub mod ssh_keys;

use std::time::Duration;

use crate::components::{AntAlertOptions, AntAlertSeverity, ant_alert};
use crate::state::{ActiveTab, AppState, StatusSeverity};
use crate::theme::AntTheme;

/// Renders the entire `connmgr` UI for the current frame.
pub fn render_app(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let ctx = ui.ctx().clone();
    let had_input = ctx.input(|i| {
        i.events.iter().any(|ev| {
            matches!(
                ev,
                egui::Event::Key { pressed: true, .. }
                    | egui::Event::PointerButton { pressed: true, .. }
                    | egui::Event::Text(_)
                    | egui::Event::MouseWheel { .. }
            )
        })
    });
    if had_input {
        state.record_activity();
    }

    state.check_autolock();
    state.poll_ipc();
    if state.has_live_sessions() {
        ctx.request_repaint_after(Duration::from_millis(50));
    }

    if state.is_unlocked() {
        let (focus_search, save_shortcut) = ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(egui::Key::K),
                i.modifiers.command && i.key_pressed(egui::Key::S),
            )
        });
        if focus_search {
            state.focus_search_requested = true;
        }
        if save_shortcut && state.active_tab == ActiveTab::Connections && state.editor.is_some() {
            let _ = state.save_editor_profile(false);
        }
    }

    if let Some(gate) = state.auth_gate() {
        login::render(ui, theme, state, gate);
        return;
    }

    header::render(ui, theme, state);

    if let Some(banner) = state.banner.clone() {
        egui::Panel::top("connmgr_status_banner")
            .frame(theme.detail_scroll_frame())
            .show(ui, |ui| {
                let severity = match banner.severity {
                    StatusSeverity::Info => AntAlertSeverity::Info,
                    StatusSeverity::Success => AntAlertSeverity::Success,
                    StatusSeverity::Warning => AntAlertSeverity::Warning,
                    StatusSeverity::Error => AntAlertSeverity::Error,
                };
                let mut opts = AntAlertOptions::new(severity, &banner.title).closable(true);
                if let Some(body) = banner.body.as_deref() {
                    opts = opts.description(body);
                }
                if ant_alert(ui, theme, opts) {
                    state.banner = None;
                }
            });
    }

    match state.active_tab {
        ActiveTab::Connections => connections::render(ui, theme, state),
        ActiveTab::SshKeys => ssh_keys::render(ui, theme, state),
    }

    settings_modal::render(&ctx, theme, state);
    conflict_modal::render(&ctx, theme, state);
    prompt_modal::render(&ctx, theme, state);
}
