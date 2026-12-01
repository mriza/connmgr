//! SSH Keys workspace: discovery, permission checks/repair, generation, public key viewer, and deletion.

use egui::{Id, ScrollArea};
use ssh_keys_core::{KeyAlgorithm, KeyPermissionStatus};
use zeroize::Zeroize;

use crate::components::{
    AntAlertOptions, AntAlertSeverity, AntButtonOptions, AntCardOptions, AntControlSize,
    AntFormItemOptions, AntInputOptions, AntModalOptions, AntModalResult, AntModalSize,
    AntSelectOptions, AntSemanticColor, ant_alert, ant_button, ant_card_with_header, ant_empty,
    ant_form_item, ant_input, ant_modal, ant_select, ant_switch, ant_tag,
};
use crate::state::{
    AppState, DeleteKeyConfirmState, GenerateKeyModalState, KeyPassphraseModalState, StatusBanner,
    StatusSeverity,
};
use crate::theme::AntTheme;

enum KeyCardAction {
    CopyPublicKey(std::path::PathBuf),
    ViewPublicKey(String, std::path::PathBuf),
    FixPermissions(String, std::path::PathBuf),
    OpenSavePassphrase(String, std::path::PathBuf),
    RemovePassphrase(std::path::PathBuf),
    ConfirmDelete(DeleteKeyConfirmState),
}

/// Renders the SSH Keys workspace and its modals.
pub fn render(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let ctx = ui.ctx().clone();
    render_workspace(ui, theme, state);
    render_generate_key_modal(&ctx, theme, state);
    render_public_key_modal(&ctx, theme, state);
    render_passphrase_modal(&ctx, theme, state);
    render_delete_key_modal(&ctx, theme, state);
}

fn render_workspace(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let ctx = ui.ctx().clone();
    let mut pending_action: Option<KeyCardAction> = None;

    egui::CentralPanel::default()
        .frame(theme.detail_scroll_frame())
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(theme.rich_heading(state.t("ssh_keys.title")));
                    ui.label(theme.rich_secondary(state.t("ssh_keys.subtitle")));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ant_button(
                        ui,
                        theme,
                        &state.t("ssh_keys.new_key"),
                        AntButtonOptions::primary(),
                    )
                    .clicked()
                    {
                        state.generate_key_modal = GenerateKeyModalState {
                            open: true,
                            ..Default::default()
                        };
                    }
                    if ant_button(
                        ui,
                        theme,
                        &state.t("common.refresh"),
                        AntButtonOptions::default(),
                    )
                    .clicked()
                    {
                        state.refresh_keys();
                    }
                });
            });

            ui.add_space(theme.space_md());

            let keys: Vec<_> = state.filtered_keys().into_iter().cloned().collect();
            if keys.is_empty() {
                let desc = if state.search_query.trim().is_empty() {
                    state.t("ssh_keys.empty")
                } else {
                    state.t_args(
                        "ssh_keys.no_matches",
                        &[("query", state.search_query.trim())],
                    )
                };
                ant_empty(ui, theme, &state.t("ssh_keys.title"), Some(&desc), |ui| {
                    if ant_button(
                        ui,
                        theme,
                        &state.t("ssh_keys.new_key"),
                        AntButtonOptions::primary(),
                    )
                    .clicked()
                    {
                        state.generate_key_modal = GenerateKeyModalState {
                            open: true,
                            ..Default::default()
                        };
                    }
                });
                return;
            }

            let fp_label = state.t("ssh_keys.fields.fingerprint");
            let comment_label = state.t("ssh_keys.fields.comment");
            let path_label = state.t("ssh_keys.fields.path");
            let linked_label = state.t("ssh_keys.fields.linked_hosts");
            let none_label = state.t("common.none");
            let encrypted_badge = state.t("ssh_keys.badges.encrypted");
            let unencrypted_badge = state.t("ssh_keys.badges.unencrypted");
            let perms_ok_badge = state.t("ssh_keys.badges.perms_ok");
            let in_vault_badge = state.t("ssh_keys.badges.passphrase_in_vault");

            let copy_btn = state.t("ssh_keys.actions.copy_public_key");
            let view_btn = state.t("ssh_keys.actions.view_public_key");
            let fix_btn = state.t("ssh_keys.actions.fix_permissions");
            let save_pp_btn = state.t("ssh_keys.actions.save_passphrase");
            let clear_pp_btn = state.t("ssh_keys.actions.clear_passphrase");
            let delete_btn = state.t("ssh_keys.actions.delete");

            ScrollArea::vertical()
                .id_salt("connmgr_ssh_keys_list")
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for key in keys {
                        let has_pp_in_vault = state.key_has_vault_passphrase(&key.private_path);
                        let alg_tag = format!("{} {}", key.algorithm, key.bits);

                        ant_card_with_header(
                            ui,
                            theme,
                            &key.name,
                            |ui| {
                                ant_tag(ui, theme, &alg_tag, AntSemanticColor::Primary, false);
                                match key.permission_status {
                                    KeyPermissionStatus::Secure => {
                                        ant_tag(
                                            ui,
                                            theme,
                                            &perms_ok_badge,
                                            AntSemanticColor::Success,
                                            false,
                                        );
                                    }
                                    KeyPermissionStatus::TooPermissive(mode) => {
                                        let mode_str = format!("{mode:04o}");
                                        let label = state.t_args(
                                            "ssh_keys.badges.perms_insecure",
                                            &[("mode", &mode_str)],
                                        );
                                        ant_tag(ui, theme, &label, AntSemanticColor::Error, false);
                                    }
                                    KeyPermissionStatus::Unknown => {}
                                }
                                if key.is_encrypted {
                                    ant_tag(
                                        ui,
                                        theme,
                                        &encrypted_badge,
                                        AntSemanticColor::Warning,
                                        false,
                                    );
                                } else {
                                    ant_tag(
                                        ui,
                                        theme,
                                        &unencrypted_badge,
                                        AntSemanticColor::Default,
                                        false,
                                    );
                                }
                                if has_pp_in_vault {
                                    ant_tag(
                                        ui,
                                        theme,
                                        &in_vault_badge,
                                        AntSemanticColor::Success,
                                        false,
                                    );
                                }
                            },
                            AntCardOptions::default(),
                            |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(theme.rich_secondary(&fp_label));
                                    ui.label(theme.rich_mono(&key.fingerprint_sha256));
                                });
                                ui.horizontal(|ui| {
                                    ui.label(theme.rich_secondary(&path_label));
                                    ui.label(
                                        theme.rich_mono_sm(key.private_path.display().to_string()),
                                    );
                                });
                                if !key.comment.is_empty() {
                                    ui.horizontal(|ui| {
                                        ui.label(theme.rich_secondary(&comment_label));
                                        ui.label(theme.rich_text(&key.comment));
                                    });
                                }
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(theme.rich_secondary(&linked_label));
                                    if key.linked_hosts.is_empty() {
                                        ui.label(theme.rich_secondary(&none_label));
                                    } else {
                                        for host in &key.linked_hosts {
                                            ant_tag(ui, theme, host, AntSemanticColor::Info, false);
                                        }
                                    }
                                });

                                ui.add_space(theme.space_sm());
                                ui.horizontal_wrapped(|ui| {
                                    if ant_button(
                                        ui,
                                        theme,
                                        &copy_btn,
                                        AntButtonOptions::default().size(AntControlSize::Small),
                                    )
                                    .clicked()
                                    {
                                        pending_action = Some(KeyCardAction::CopyPublicKey(
                                            key.private_path.clone(),
                                        ));
                                    }
                                    if ant_button(
                                        ui,
                                        theme,
                                        &view_btn,
                                        AntButtonOptions::default().size(AntControlSize::Small),
                                    )
                                    .clicked()
                                    {
                                        pending_action = Some(KeyCardAction::ViewPublicKey(
                                            key.name.clone(),
                                            key.private_path.clone(),
                                        ));
                                    }
                                    if matches!(
                                        key.permission_status,
                                        KeyPermissionStatus::TooPermissive(_)
                                    ) && ant_button(
                                        ui,
                                        theme,
                                        &fix_btn,
                                        AntButtonOptions::primary().size(AntControlSize::Small),
                                    )
                                    .clicked()
                                    {
                                        pending_action = Some(KeyCardAction::FixPermissions(
                                            key.name.clone(),
                                            key.private_path.clone(),
                                        ));
                                    }
                                    if key.is_encrypted {
                                        if ant_button(
                                            ui,
                                            theme,
                                            &save_pp_btn,
                                            AntButtonOptions::default().size(AntControlSize::Small),
                                        )
                                        .clicked()
                                        {
                                            pending_action =
                                                Some(KeyCardAction::OpenSavePassphrase(
                                                    key.name.clone(),
                                                    key.private_path.clone(),
                                                ));
                                        }
                                        if has_pp_in_vault
                                            && ant_button(
                                                ui,
                                                theme,
                                                &clear_pp_btn,
                                                AntButtonOptions::default()
                                                    .size(AntControlSize::Small),
                                            )
                                            .clicked()
                                        {
                                            pending_action = Some(KeyCardAction::RemovePassphrase(
                                                key.private_path.clone(),
                                            ));
                                        }
                                    }
                                    if ant_button(
                                        ui,
                                        theme,
                                        &delete_btn,
                                        AntButtonOptions::danger().size(AntControlSize::Small),
                                    )
                                    .clicked()
                                    {
                                        pending_action = Some(KeyCardAction::ConfirmDelete(
                                            DeleteKeyConfirmState {
                                                key_name: key.name.clone(),
                                                key_path: key.private_path.clone(),
                                                linked_hosts: key.linked_hosts.clone(),
                                            },
                                        ));
                                    }
                                });
                            },
                        );
                        ui.add_space(theme.space_sm());
                    }
                });
        });

    if let Some(action) = pending_action {
        match action {
            KeyCardAction::CopyPublicKey(path) => {
                if let Some(pub_key) = state.read_public_key(&path) {
                    ctx.copy_text(pub_key);
                    state.banner = Some(StatusBanner {
                        severity: StatusSeverity::Success,
                        title: state.t("ssh_keys.actions.copied_toast"),
                        body: None,
                    });
                }
            }
            KeyCardAction::ViewPublicKey(name, path) => {
                if let Some(pub_key) = state.read_public_key(&path) {
                    state.public_key_modal.key_name = name;
                    state.public_key_modal.public_key_text = pub_key;
                    state.public_key_modal.open = true;
                }
            }
            KeyCardAction::FixPermissions(name, path) => {
                state.fix_key_permissions(&name, &path);
            }
            KeyCardAction::OpenSavePassphrase(name, path) => {
                state.key_passphrase_modal = KeyPassphraseModalState {
                    open: true,
                    key_name: name,
                    key_path: path,
                    passphrase: zeroize::Zeroizing::new(String::new()),
                    error: None,
                };
            }
            KeyCardAction::RemovePassphrase(path) => {
                state.remove_key_passphrase(&path);
            }
            KeyCardAction::ConfirmDelete(confirm) => {
                state.confirm_delete_key = Some(confirm);
            }
        }
    }
}

fn render_generate_key_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.generate_key_modal.open {
        return;
    }

    let title = state.t("ssh_keys.generate.title");
    let alg_label = state.t("ssh_keys.generate.algorithm_label");
    let name_label = state.t("ssh_keys.generate.name_label");
    let name_ph = state.t("ssh_keys.generate.name_placeholder");
    let comment_label = state.t("ssh_keys.generate.comment_label");
    let comment_ph = state.t("ssh_keys.generate.comment_placeholder");
    let pp_label = state.t("ssh_keys.generate.passphrase_label");
    let pp_ph = state.t("ssh_keys.generate.passphrase_placeholder");
    let save_pp_label = state.t("ssh_keys.generate.save_passphrase_to_vault");
    let overwrite_label = state.t("ssh_keys.generate.confirm_overwrite");
    let submit_label = state.t("ssh_keys.generate.submit");
    let cancel_label = state.t("common.cancel");
    let overwrite_warn = state.t_args(
        "ssh_keys.generate.overwrite_warning",
        &[("name", state.generate_key_modal.filename.trim())],
    );

    let algorithms = [
        (KeyAlgorithm::Ed25519, "Ed25519"),
        (KeyAlgorithm::Rsa4096, "RSA-4096"),
        (KeyAlgorithm::EcdsaP256, "ECDSA P-256"),
        (KeyAlgorithm::EcdsaP384, "ECDSA P-384"),
    ];

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_generate_key_modal"),
        AntModalOptions::new(&title, &submit_label, &cancel_label).size(AntModalSize::Medium),
        |ui| {
            if let Some(err) = state.generate_key_modal.error.as_deref() {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Error, err),
                );
                ui.add_space(theme.space_sm());
            }

            if state.generate_key_modal.already_exists_warning {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Warning, &overwrite_warn),
                );
                ui.add_space(theme.space_xs());
                ant_switch(
                    ui,
                    theme,
                    &mut state.generate_key_modal.overwrite,
                    Some(&overwrite_label),
                    false,
                );
                ui.add_space(theme.space_sm());
            }

            ant_form_item(ui, theme, AntFormItemOptions::new(&alg_label), |ui| {
                ant_select(
                    ui,
                    theme,
                    "connmgr_keygen_algorithm_select",
                    &mut state.generate_key_modal.algorithm,
                    &algorithms,
                    AntSelectOptions::default().width(ui.available_width()),
                );
            });

            ant_form_item(
                ui,
                theme,
                AntFormItemOptions::new(&name_label).required(true),
                |ui| {
                    if ant_input(
                        ui,
                        theme,
                        &mut state.generate_key_modal.filename,
                        AntInputOptions::default()
                            .placeholder(&name_ph)
                            .monospace(true)
                            .desired_width(ui.available_width()),
                    )
                    .changed()
                    {
                        state.generate_key_modal.already_exists_warning = false;
                        state.generate_key_modal.overwrite = false;
                    }
                },
            );

            ant_form_item(ui, theme, AntFormItemOptions::new(&comment_label), |ui| {
                ant_input(
                    ui,
                    theme,
                    &mut state.generate_key_modal.comment,
                    AntInputOptions::default()
                        .placeholder(&comment_ph)
                        .desired_width(ui.available_width()),
                );
            });

            ant_form_item(ui, theme, AntFormItemOptions::new(&pp_label), |ui| {
                ant_input(
                    ui,
                    theme,
                    &mut state.generate_key_modal.passphrase,
                    AntInputOptions::default()
                        .password(true)
                        .placeholder(&pp_ph)
                        .desired_width(ui.available_width()),
                );
            });

            let has_pp = !state.generate_key_modal.passphrase.is_empty();
            ant_switch(
                ui,
                theme,
                &mut state.generate_key_modal.save_passphrase_to_vault,
                Some(&save_pp_label),
                !has_pp,
            );
        },
    );

    if res == AntModalResult::Confirmed {
        let _ = state.submit_generate_key();
    } else if res == AntModalResult::Cancelled {
        state.generate_key_modal.passphrase.zeroize();
        state.generate_key_modal = GenerateKeyModalState::default();
    }
}

fn render_public_key_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.public_key_modal.open {
        return;
    }

    let title = state.t_args(
        "ssh_keys.public_key_modal.title",
        &[("name", &state.public_key_modal.key_name)],
    );
    let copy_label = state.t("ssh_keys.public_key_modal.copy_button");
    let close_label = state.t("common.close");
    let text = state.public_key_modal.public_key_text.clone();

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_public_key_modal"),
        AntModalOptions::new(&title, &copy_label, &close_label).size(AntModalSize::Medium),
        |ui| {
            theme.code_block_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(theme.rich_mono(&text));
            });
        },
    );

    if res == AntModalResult::Confirmed {
        ctx.copy_text(text);
        state.banner = Some(StatusBanner {
            severity: StatusSeverity::Success,
            title: state.t("ssh_keys.actions.copied_toast"),
            body: None,
        });
        state.public_key_modal.open = false;
    } else if res == AntModalResult::Cancelled {
        state.public_key_modal.open = false;
    }
}

fn render_passphrase_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.key_passphrase_modal.open {
        return;
    }

    let title = state.t_args(
        "ssh_keys.passphrase_modal.title",
        &[("name", &state.key_passphrase_modal.key_name)],
    );
    let pp_label = state.t("ssh_keys.generate.passphrase_label");
    let save_label = state.t("common.save");
    let cancel_label = state.t("common.cancel");

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_key_passphrase_modal"),
        AntModalOptions::new(&title, &save_label, &cancel_label).size(AntModalSize::Small),
        |ui| {
            if let Some(err) = state.key_passphrase_modal.error.as_deref() {
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Error, err),
                );
                ui.add_space(theme.space_sm());
            }
            ant_form_item(
                ui,
                theme,
                AntFormItemOptions::new(&pp_label).required(true),
                |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut state.key_passphrase_modal.passphrase,
                        AntInputOptions::default()
                            .password(true)
                            .desired_width(ui.available_width()),
                    );
                },
            );
        },
    );

    if res == AntModalResult::Confirmed {
        let _ = state.save_key_passphrase_modal();
    } else if res == AntModalResult::Cancelled {
        state.key_passphrase_modal.passphrase.zeroize();
        state.key_passphrase_modal = KeyPassphraseModalState::default();
    }
}

fn render_delete_key_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    let Some(target) = state.confirm_delete_key.clone() else {
        return;
    };

    let title = state.t("confirm.delete_key.title");
    let body = if target.linked_hosts.is_empty() {
        state.t_args(
            "confirm.delete_key.body_unlinked",
            &[("name", &target.key_name)],
        )
    } else {
        state.t_args(
            "confirm.delete_key.body",
            &[
                ("name", &target.key_name),
                ("count", &target.linked_hosts.len().to_string()),
            ],
        )
    };
    let delete_label = state.t("common.delete");
    let cancel_label = state.t("common.cancel");

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_delete_key_modal"),
        AntModalOptions::new(&title, &delete_label, &cancel_label).destructive(true),
        |ui| {
            ui.label(theme.rich_text(&body));
            if !target.linked_hosts.is_empty() {
                ui.add_space(theme.space_sm());
                ui.horizontal_wrapped(|ui| {
                    for host in &target.linked_hosts {
                        ant_tag(ui, theme, host, AntSemanticColor::Warning, false);
                    }
                });
            }
        },
    );

    if res == AntModalResult::Confirmed {
        state.confirm_delete_key_pair();
    } else if res == AntModalResult::Cancelled {
        state.confirm_delete_key = None;
    }
}
