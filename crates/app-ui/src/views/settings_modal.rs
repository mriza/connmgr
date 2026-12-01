//! Settings modal: Theme, Language, Terminal, Vault Security, and SSH Config Backups.

use std::path::PathBuf;

use egui::{Id, ScrollArea};
use i18n_core::LocaleCode;
use terminal_launcher::{TerminalConfig, TerminalPreset};
use zeroize::Zeroize;

use crate::components::{
    AntAlertOptions, AntAlertSeverity, AntButtonOptions, AntControlSize, AntFormItemOptions,
    AntInputOptions, AntModalOptions, AntModalResult, AntModalSize, AntSelectOptions, ant_alert,
    ant_button, ant_divider, ant_form_item, ant_input, ant_modal, ant_select, ant_switch,
};
use crate::settings::ThemeMode;
use crate::state::AppState;
use crate::theme::AntTheme;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TerminalOption {
    Auto,
    Preset(TerminalPreset),
    Custom,
}

/// Renders the Settings modal and any nested confirmation sub-dialogs.
pub fn render(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.settings_modal.open {
        return;
    }

    let title = state.t("settings.title");
    let subtitle = state.t("settings.subtitle");
    let close_label = state.t("common.close");
    let ok_label = state.t("common.ok");

    let mut apply_custom_term = false;
    let mut rescan_terminals = false;
    let mut apply_ssh_path = false;
    let mut reset_ssh_path = false;
    let mut submit_change_pw = false;
    let mut submit_keyring_enable = false;
    let mut disable_keyring = false;
    let mut restore_entry = None;

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_settings_modal"),
        AntModalOptions::new(&title, &ok_label, &close_label).size(AntModalSize::Medium),
        |ui| {
            ui.label(theme.rich_secondary(&subtitle));
            ui.add_space(theme.space_sm());

            if let Some(err) = state.settings_modal.error.as_deref() {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Error, err),
                );
                ui.add_space(theme.space_sm());
            }

            // 1. Appearance & Language
            ui.label(theme.rich_title(state.t("settings.appearance.heading")));
            ui.add_space(theme.space_xs());

            let theme_system = state.t("settings.appearance.theme_system");
            let theme_light = state.t("settings.appearance.theme_light");
            let theme_dark = state.t("settings.appearance.theme_dark");
            let mut theme_mode = state.settings.theme_mode;
            let theme_options = [
                (ThemeMode::System, theme_system.as_str()),
                (ThemeMode::Light, theme_light.as_str()),
                (ThemeMode::Dark, theme_dark.as_str()),
            ];
            let theme_label = state.t("settings.appearance.theme_label");
            ant_form_item(ui, theme, AntFormItemOptions::new(&theme_label), |ui| {
                if ant_select(
                    ui,
                    theme,
                    "connmgr_settings_theme_select",
                    &mut theme_mode,
                    &theme_options,
                    AntSelectOptions::default().width(ui.available_width()),
                ) {
                    state.set_theme_mode(theme_mode);
                }
            });

            let lang_en = state.t("settings.appearance.language_english");
            let lang_id = state.t("settings.appearance.language_indonesian");
            let mut locale = state.settings.locale;
            let lang_options = [
                (LocaleCode::Default, lang_en.as_str()),
                (LocaleCode::IdId, lang_id.as_str()),
            ];
            let lang_label = state.t("settings.appearance.language_label");
            ant_form_item(ui, theme, AntFormItemOptions::new(&lang_label), |ui| {
                if ant_select(
                    ui,
                    theme,
                    "connmgr_settings_locale_select",
                    &mut locale,
                    &lang_options,
                    AntSelectOptions::default().width(ui.available_width()),
                ) {
                    state.set_locale(locale);
                }
            });

            ant_divider(ui, theme, None);

            // 2. External Terminal
            ui.label(theme.rich_title(state.t("settings.terminal.heading")));
            ui.add_space(theme.space_xs());

            let detected_items: Vec<(TerminalPreset, &'static str, String)> = state
                .settings_modal
                .detected_terminals
                .iter()
                .map(|d| {
                    (
                        d.preset,
                        d.display_name,
                        d.executable_path.display().to_string(),
                    )
                })
                .collect();
            let auto_label = if let Some((_, first_name, _)) = detected_items.first() {
                state.t_args(
                    "settings.terminal.preset_auto_detected",
                    &[("name", first_name)],
                )
            } else {
                state.t("settings.terminal.preset_auto_none")
            };
            let custom_label = state.t("settings.terminal.preset_custom");
            let missing_saved = state.missing_saved_terminal_preset();
            let missing_option_label = missing_saved.map(|saved| {
                state.t_args(
                    "settings.terminal.missing_preset_option",
                    &[("name", saved.display_name())],
                )
            });

            let mut term_choice = match &state.settings.terminal {
                TerminalConfig::Auto => TerminalOption::Auto,
                TerminalConfig::Preset(p) => TerminalOption::Preset(*p),
                TerminalConfig::Custom { .. } => TerminalOption::Custom,
            };

            let mut term_options: Vec<(TerminalOption, &str)> =
                vec![(TerminalOption::Auto, auto_label.as_str())];
            for (preset, name, _) in &detected_items {
                term_options.push((TerminalOption::Preset(*preset), *name));
            }
            if let (Some(saved), Some(label)) = (missing_saved, missing_option_label.as_deref()) {
                term_options.push((TerminalOption::Preset(saved), label));
            }
            term_options.push((TerminalOption::Custom, custom_label.as_str()));

            let preset_label = state.t("settings.terminal.preset_label");
            ant_form_item(ui, theme, AntFormItemOptions::new(&preset_label), |ui| {
                if ant_select(
                    ui,
                    theme,
                    "connmgr_settings_terminal_select",
                    &mut term_choice,
                    &term_options,
                    AntSelectOptions::default().width(ui.available_width()),
                ) {
                    match term_choice {
                        TerminalOption::Auto => state.set_terminal_config(TerminalConfig::Auto),
                        TerminalOption::Preset(p) => {
                            state.set_terminal_config(TerminalConfig::Preset(p))
                        }
                        TerminalOption::Custom => {
                            apply_custom_term = true;
                        }
                    }
                }
            });

            if let Some(saved) = missing_saved {
                let warn_msg = state.t_args(
                    "settings.terminal.missing_preset_warning",
                    &[("name", saved.display_name())],
                );
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Warning, &warn_msg),
                );
                ui.add_space(theme.space_xs());
            }

            let active_path = match &state.settings.terminal {
                TerminalConfig::Auto => detected_items.first().map(|(_, _, path)| path.clone()),
                TerminalConfig::Preset(p) => detected_items
                    .iter()
                    .find(|(preset, _, _)| preset == p)
                    .map(|(_, _, path)| path.clone()),
                TerminalConfig::Custom { executable, .. } => {
                    (!executable.as_os_str().is_empty()).then(|| executable.display().to_string())
                }
            };
            let detected_count_label = state.t_args(
                "settings.terminal.status_detected_count",
                &[("count", &detected_items.len().to_string())],
            );
            let rescan_label = state.t("settings.terminal.rescan");
            ui.horizontal_wrapped(|ui| {
                ui.label(theme.rich_secondary(&detected_count_label));
                if let Some(path) = active_path.as_deref() {
                    let path_label =
                        state.t_args("settings.terminal.status_path", &[("path", path)]);
                    ui.label(theme.rich_mono_sm(path_label));
                }
                if ant_button(
                    ui,
                    theme,
                    &rescan_label,
                    AntButtonOptions::default().size(AntControlSize::Small),
                )
                .clicked()
                {
                    rescan_terminals = true;
                }
            });
            ui.add_space(theme.space_xs());

            if matches!(term_choice, TerminalOption::Custom)
                || matches!(state.settings.terminal, TerminalConfig::Custom { .. })
            {
                let exe_label = state.t("settings.terminal.custom_exe_label");
                let exe_ph = state.t("settings.terminal.custom_exe_placeholder");
                let args_label = state.t("settings.terminal.custom_args_label");
                let args_ph = state.t("settings.terminal.custom_args_placeholder");

                ant_form_item(ui, theme, AntFormItemOptions::new(&exe_label), |ui| {
                    if ant_input(
                        ui,
                        theme,
                        &mut state.settings_modal.custom_terminal_exe,
                        AntInputOptions::default()
                            .placeholder(&exe_ph)
                            .monospace(true)
                            .desired_width(ui.available_width()),
                    )
                    .lost_focus()
                    {
                        apply_custom_term = true;
                    }
                });
                ant_form_item(ui, theme, AntFormItemOptions::new(&args_label), |ui| {
                    if ant_input(
                        ui,
                        theme,
                        &mut state.settings_modal.custom_terminal_args,
                        AntInputOptions::default()
                            .placeholder(&args_ph)
                            .monospace(true)
                            .desired_width(ui.available_width()),
                    )
                    .lost_focus()
                    {
                        apply_custom_term = true;
                    }
                });
                if ant_button(
                    ui,
                    theme,
                    &state.t("settings.config.apply_path"),
                    AntButtonOptions::default().size(AntControlSize::Small),
                )
                .clicked()
                {
                    apply_custom_term = true;
                }
            }

            ant_divider(ui, theme, None);

            // 3. Vault & Security
            ui.label(theme.rich_title(state.t("settings.vault.heading")));
            ui.add_space(theme.space_xs());

            let autolock_label = state.t("settings.vault.autolock_label");
            let unit_label = state.t("settings.vault.autolock_unit");
            let never_label = state.t("settings.vault.autolock_never");
            let opt_5 = format!("5 {unit_label}");
            let opt_15 = format!("15 {unit_label}");
            let opt_30 = format!("30 {unit_label}");
            let opt_60 = format!("60 {unit_label}");
            let mut autolock_mins = state.settings.vault_autolock_minutes;
            let autolock_options = [
                (0u32, never_label.as_str()),
                (5u32, opt_5.as_str()),
                (15u32, opt_15.as_str()),
                (30u32, opt_30.as_str()),
                (60u32, opt_60.as_str()),
            ];
            ant_form_item(ui, theme, AntFormItemOptions::new(&autolock_label), |ui| {
                if ant_select(
                    ui,
                    theme,
                    "connmgr_settings_autolock_select",
                    &mut autolock_mins,
                    &autolock_options,
                    AntSelectOptions::default().width(ui.available_width()),
                ) {
                    state.set_autolock_minutes(autolock_mins);
                }
            });

            let mut keyring_checked = state.settings.use_os_keyring;
            let keyring_label = state.t("settings.vault.os_keyring_label");
            if ant_switch(ui, theme, &mut keyring_checked, Some(&keyring_label), false).changed() {
                if keyring_checked {
                    state.settings_modal.show_keyring_password_prompt = true;
                    state.settings_modal.keyring_error = None;
                } else {
                    disable_keyring = true;
                }
            }
            ui.label(theme.rich_secondary(state.t("settings.vault.os_keyring_help")));

            if state.settings_modal.show_keyring_password_prompt {
                ui.add_space(theme.space_xs());
                if let Some(err) = state.settings_modal.keyring_error.as_deref() {
                    ant_alert(
                        ui,
                        theme,
                        AntAlertOptions::new(AntAlertSeverity::Error, err),
                    );
                }
                ui.label(theme.rich_text(state.t("settings.vault.keyring_unlock_prompt")));
                let keyring_pw_ph = state.t("auth.unlock.password_placeholder");
                ant_input(
                    ui,
                    theme,
                    &mut state.settings_modal.keyring_confirm_password,
                    AntInputOptions::default()
                        .password(true)
                        .placeholder(&keyring_pw_ph)
                        .desired_width(ui.available_width()),
                );
                ui.horizontal(|ui| {
                    if ant_button(
                        ui,
                        theme,
                        &state.t("common.confirm"),
                        AntButtonOptions::primary().size(AntControlSize::Small),
                    )
                    .clicked()
                    {
                        submit_keyring_enable = true;
                    }
                    if ant_button(
                        ui,
                        theme,
                        &state.t("common.cancel"),
                        AntButtonOptions::default().size(AntControlSize::Small),
                    )
                    .clicked()
                    {
                        state.settings_modal.show_keyring_password_prompt = false;
                        state.settings_modal.keyring_confirm_password.zeroize();
                        state.settings_modal.keyring_error = None;
                    }
                });
            }

            ui.add_space(theme.space_xs());
            if ant_button(
                ui,
                theme,
                &state.t("settings.vault.change_password_button"),
                AntButtonOptions::default(),
            )
            .clicked()
            {
                state.settings_modal.show_change_password =
                    !state.settings_modal.show_change_password;
                state.settings_modal.change_pw_error = None;
            }

            if state.settings_modal.show_change_password {
                ui.add_space(theme.space_sm());
                if let Some(err) = state.settings_modal.change_pw_error.as_deref() {
                    ant_alert(
                        ui,
                        theme,
                        AntAlertOptions::new(AntAlertSeverity::Error, err),
                    );
                    ui.add_space(theme.space_xs());
                }
                let cur_label = state.t("auth.change_password.current_label");
                let new_label = state.t("auth.change_password.new_label");
                let conf_label = state.t("auth.change_password.confirm_label");
                ant_form_item(ui, theme, AntFormItemOptions::new(&cur_label), |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut state.settings_modal.change_pw_current,
                        AntInputOptions::default()
                            .password(true)
                            .desired_width(ui.available_width()),
                    );
                });
                ant_form_item(ui, theme, AntFormItemOptions::new(&new_label), |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut state.settings_modal.change_pw_new,
                        AntInputOptions::default()
                            .password(true)
                            .desired_width(ui.available_width()),
                    );
                });
                ant_form_item(ui, theme, AntFormItemOptions::new(&conf_label), |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut state.settings_modal.change_pw_confirm,
                        AntInputOptions::default()
                            .password(true)
                            .desired_width(ui.available_width()),
                    );
                });
                if ant_button(
                    ui,
                    theme,
                    &state.t("auth.change_password.submit"),
                    AntButtonOptions::primary().size(AntControlSize::Small),
                )
                .clicked()
                {
                    submit_change_pw = true;
                }
            }

            ant_divider(ui, theme, None);

            // 4. SSH Config & Backups
            ui.label(theme.rich_title(state.t("settings.config.heading")));
            ui.add_space(theme.space_xs());

            let cfg_label = state.t("settings.config.ssh_config_path_label");
            let cfg_ph = state.t("settings.config.ssh_config_path_placeholder");
            ant_form_item(ui, theme, AntFormItemOptions::new(&cfg_label), |ui| {
                ant_input(
                    ui,
                    theme,
                    &mut state.settings_modal.ssh_config_path_input,
                    AntInputOptions::default()
                        .placeholder(&cfg_ph)
                        .monospace(true)
                        .desired_width(ui.available_width()),
                );
                ui.add_space(theme.space_xxs());
                ui.horizontal(|ui| {
                    if ant_button(
                        ui,
                        theme,
                        &state.t("settings.config.apply_path"),
                        AntButtonOptions::default().size(AntControlSize::Small),
                    )
                    .clicked()
                    {
                        apply_ssh_path = true;
                    }
                    if ant_button(
                        ui,
                        theme,
                        &state.t("settings.config.reset_default_path"),
                        AntButtonOptions::default().size(AntControlSize::Small),
                    )
                    .clicked()
                    {
                        reset_ssh_path = true;
                    }
                });
            });

            ui.label(theme.rich_medium(state.t("settings.config.backups_heading")));
            ui.add_space(theme.space_xs());
            if state.settings_modal.backups.is_empty() {
                ui.label(theme.rich_secondary(state.t("settings.config.backups_empty")));
            } else {
                let restore_label = state.t("settings.config.restore_backup");
                ScrollArea::vertical()
                    .id_salt("connmgr_settings_backups_list")
                    .max_height(theme.scroll_list_max_height() * 0.45)
                    .show(ui, |ui| {
                        for entry in &state.settings_modal.backups {
                            ui.horizontal(|ui| {
                                ui.label(theme.rich_mono_sm(&entry.timestamp_label));
                                ui.label(theme.rich_secondary(format!("({} B)", entry.size_bytes)));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ant_button(
                                            ui,
                                            theme,
                                            &restore_label,
                                            AntButtonOptions::default().size(AntControlSize::Small),
                                        )
                                        .clicked()
                                        {
                                            restore_entry = Some(entry.clone());
                                        }
                                    },
                                );
                            });
                        }
                    });
            }
        },
    );

    if apply_custom_term {
        state.apply_custom_terminal();
    }
    if rescan_terminals {
        state.refresh_detected_terminals();
    }
    if disable_keyring {
        state.disable_os_keyring();
    }
    if submit_keyring_enable {
        let _ = state.enable_os_keyring_from_input();
    }
    if submit_change_pw {
        let _ = state.submit_change_master_password();
    }
    if apply_ssh_path {
        let p = state.settings_modal.ssh_config_path_input.trim().to_owned();
        state.apply_ssh_config_path((!p.is_empty()).then(|| PathBuf::from(p)));
    }
    if reset_ssh_path {
        state.apply_ssh_config_path(None);
    }
    if let Some(entry) = restore_entry {
        state.settings_modal.pending_restore_backup = Some(entry);
    }

    if let Some(pending_backup) = state.settings_modal.pending_restore_backup.clone() {
        let confirm_title = state.t("settings.config.backups_heading");
        let confirm_body = state.t_args(
            "settings.config.restore_confirm",
            &[("name", &pending_backup.timestamp_label)],
        );
        let confirm_res = ant_modal(
            ctx,
            theme,
            Id::unique("connmgr_restore_backup_confirm_modal"),
            AntModalOptions::new(
                &confirm_title,
                &state.t("settings.config.restore_backup"),
                &state.t("common.cancel"),
            )
            .destructive(true),
            |ui| {
                ui.label(theme.rich_text(&confirm_body));
            },
        );
        if confirm_res == AntModalResult::Confirmed {
            state.restore_backup(&pending_backup);
        } else if confirm_res == AntModalResult::Cancelled {
            state.settings_modal.pending_restore_backup = None;
        }
    }

    if matches!(res, AntModalResult::Confirmed | AntModalResult::Cancelled)
        && state.settings_modal.pending_restore_backup.is_none()
    {
        if res == AntModalResult::Confirmed
            && matches!(state.settings.terminal, TerminalConfig::Custom { .. })
        {
            state.apply_custom_terminal();
        }
        state.settings_modal.change_pw_current.zeroize();
        state.settings_modal.change_pw_new.zeroize();
        state.settings_modal.change_pw_confirm.zeroize();
        state.settings_modal.keyring_confirm_password.zeroize();
        state.settings_modal.open = false;
    }
}
