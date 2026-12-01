//! Startup vault setup and master password unlock view.

use std::time::Instant;

use egui::Key;

use crate::components::{
    AntAlertOptions, AntAlertSeverity, AntButtonOptions, AntCardOptions, AntControlSize,
    AntFormItemOptions, AntInputOptions, ant_alert, ant_button, ant_card, ant_form_item, ant_input,
    ant_switch,
};
use crate::state::{AppState, AuthGateState};
use crate::theme::AntTheme;

/// Renders either the First-Time Setup card or the Master Password Unlock card.
pub fn render(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState, gate: AuthGateState) {
    egui::CentralPanel::default()
        .frame(theme.full_panel_frame())
        .show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(theme.center_card_top_space());
                ui.vertical_centered(|ui| {
                    ui.set_max_width(theme.login_card_width());
                    ui.label(theme.rich_heading(state.t("app.name")));
                    ui.add_space(theme.space_xxs());
                    ui.label(theme.rich_secondary(state.t("app.tagline")));
                    ui.add_space(theme.space_lg());

                    match gate {
                        AuthGateState::FirstTimeSetup => render_setup_card(ui, theme, state),
                        AuthGateState::Locked => render_unlock_card(ui, theme, state),
                    }
                });
            });
        });
}

fn render_setup_card(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let title = state.t("auth.setup.title");
    ant_card(
        ui,
        theme,
        AntCardOptions::default().elevated(true).title(&title),
        |ui| {
            ui.label(theme.rich_secondary(state.t("auth.setup.subtitle")));
            ui.add_space(theme.space_md());

            if let Some(err) = state.auth_error.as_deref() {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Error, err),
                );
                ui.add_space(theme.space_sm());
            }

            let pw_label = state.t("auth.setup.password_label");
            let pw_placeholder = state.t("auth.setup.password_placeholder");
            let hint = state.t("auth.setup.min_length_hint");
            ant_form_item(
                ui,
                theme,
                AntFormItemOptions::new(&pw_label)
                    .required(true)
                    .helper_text(&hint),
                |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut state.setup_password,
                        AntInputOptions::default()
                            .password(true)
                            .placeholder(&pw_placeholder)
                            .desired_width(ui.available_width())
                            .size(AntControlSize::Large),
                    );
                },
            );

            let confirm_label = state.t("auth.setup.confirm_label");
            let confirm_placeholder = state.t("auth.setup.confirm_placeholder");
            let mut enter_submit = false;
            ant_form_item(
                ui,
                theme,
                AntFormItemOptions::new(&confirm_label).required(true),
                |ui| {
                    let resp = ant_input(
                        ui,
                        theme,
                        &mut state.setup_confirm,
                        AntInputOptions::default()
                            .password(true)
                            .placeholder(&confirm_placeholder)
                            .desired_width(ui.available_width())
                            .size(AntControlSize::Large),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        enter_submit = true;
                    }
                },
            );

            let keyring_label = state.t("auth.setup.keyring_opt_in");
            ant_switch(
                ui,
                theme,
                &mut state.setup_keyring_opt_in,
                Some(&keyring_label),
                false,
            );

            ui.add_space(theme.space_md());

            let submit_clicked = ant_button(
                ui,
                theme,
                &state.t("auth.setup.submit"),
                AntButtonOptions::primary()
                    .size(AntControlSize::Large)
                    .min_width(ui.available_width()),
            )
            .clicked();

            if submit_clicked || enter_submit {
                let pw = state.setup_password.clone();
                let confirm = state.setup_confirm.clone();
                let keyring = state.setup_keyring_opt_in;
                let _ = state.setup_vault(&pw, &confirm, keyring, Instant::now());
            }
        },
    );
}

fn render_unlock_card(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let title = state.t("auth.unlock.title");
    ant_card(
        ui,
        theme,
        AntCardOptions::default().elevated(true).title(&title),
        |ui| {
            ui.label(theme.rich_secondary(state.t("auth.unlock.subtitle")));
            ui.add_space(theme.space_md());

            if let Some(notice) = state.auth_notice.as_deref() {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Info, notice),
                );
                ui.add_space(theme.space_sm());
            }

            if let Some(err) = state.auth_error.as_deref() {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Error, err),
                );
                ui.add_space(theme.space_sm());
            }

            let pw_label = state.t("auth.unlock.password_label");
            let pw_placeholder = state.t("auth.unlock.password_placeholder");
            let mut enter_submit = false;
            ant_form_item(
                ui,
                theme,
                AntFormItemOptions::new(&pw_label).required(true),
                |ui| {
                    let resp = ant_input(
                        ui,
                        theme,
                        &mut state.unlock_password,
                        AntInputOptions::default()
                            .password(true)
                            .placeholder(&pw_placeholder)
                            .desired_width(ui.available_width())
                            .size(AntControlSize::Large),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        enter_submit = true;
                    }
                },
            );

            ui.add_space(theme.space_sm());

            let submit_clicked = ant_button(
                ui,
                theme,
                &state.t("auth.unlock.submit"),
                AntButtonOptions::primary()
                    .size(AntControlSize::Large)
                    .min_width(ui.available_width()),
            )
            .clicked();

            if submit_clicked || enter_submit {
                let pw = state.unlock_password.clone();
                let _ = state.unlock_vault(&pw, Instant::now());
            }

            if state.settings.use_os_keyring {
                ui.add_space(theme.space_xs());
                if ant_button(
                    ui,
                    theme,
                    &state.t("auth.unlock.keyring_button"),
                    AntButtonOptions::default()
                        .size(AntControlSize::Large)
                        .min_width(ui.available_width()),
                )
                .clicked()
                {
                    let _ = state.try_unlock_with_keyring(Instant::now());
                }
            }
        },
    );
}
