//! Top navigation bar with workspace tabs, Ctrl/Cmd+K search, Lock Vault, and Settings.

use egui::{Align, Layout};

use crate::components::{
    AntBadgeContent, AntButtonOptions, AntControlSize, AntInputOptions, AntSemanticColor,
    AntTabItem, ant_badge, ant_button, ant_input, ant_tabs,
};
use crate::state::{ActiveTab, AppState};
use crate::theme::AntTheme;

/// Renders the persistent top navigation bar.
pub fn render(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let conn_label = state.t("nav.connections");
    let keys_label = state.t("nav.ssh_keys");
    let host_count = state.hosts().len() as u32;
    let key_count = state.discovered_keys.len() as u32;

    egui::Panel::top("connmgr_topbar")
        .min_size(theme.topbar_height())
        .frame(theme.topbar_frame())
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = theme.item_spacing_sm();
                ui.label(theme.rich_title(state.t("app.name")));
                ant_badge(
                    ui,
                    theme,
                    AntBadgeContent::Dot,
                    AntSemanticColor::Success,
                    Some(&state.t("app.unlocked_badge")),
                );

                ui.add_space(theme.space_xs());

                ant_tabs(
                    ui,
                    theme,
                    &mut state.active_tab,
                    &[
                        AntTabItem::new(ActiveTab::Connections, &conn_label).badge(host_count),
                        AntTabItem::new(ActiveTab::SshKeys, &keys_label).badge(key_count),
                    ],
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ant_button(
                        ui,
                        theme,
                        &state.t("nav.settings"),
                        AntButtonOptions::default().size(AntControlSize::Middle),
                    )
                    .clicked()
                    {
                        state.open_settings_modal();
                    }

                    if ant_button(
                        ui,
                        theme,
                        &state.t("nav.lock_vault"),
                        AntButtonOptions::default().size(AntControlSize::Middle),
                    )
                    .clicked()
                    {
                        state.lock_vault_manually();
                    }

                    let search_placeholder = state.t("nav.search_placeholder");
                    let search_width = (ui.available_width() - theme.space_xs())
                        .clamp(theme.control_lg() * 3.0, theme.select_min_width());
                    let search_resp = ant_input(
                        ui,
                        theme,
                        &mut state.search_query,
                        AntInputOptions::default()
                            .placeholder(&search_placeholder)
                            .desired_width(search_width),
                    );
                    if state.focus_search_requested {
                        search_resp.request_focus();
                        state.focus_search_requested = false;
                    }
                });
            });
        });
}
