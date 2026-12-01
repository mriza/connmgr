//! Connections workspace: filterable sidebar, Quick Connect, 4-tab editor, and modals.

use egui::{Align, CursorIcon, Id, Key, Layout, ScrollArea, Sense};
use zeroize::Zeroize;

use crate::components::{
    AntAlertOptions, AntAlertSeverity, AntButtonOptions, AntControlSize, AntFormItemOptions,
    AntInputOptions, AntModalOptions, AntModalResult, AntModalSize, AntSelectOptions,
    AntSemanticColor, AntTabItem, ant_alert, ant_button, ant_divider, ant_empty, ant_form_item,
    ant_input, ant_modal, ant_select, ant_switch, ant_tabs, ant_tag,
};
use crate::state::{AppState, ProfileDraftForm, ProfileEditorTab, StatusBanner, StatusSeverity};
use crate::theme::AntTheme;

/// Renders the Connections workspace (sidebar + detail editor + modals).
pub fn render(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let ctx = ui.ctx().clone();
    render_sidebar(ui, theme, state);
    render_detail(ui, theme, state);
    render_quick_connect_modal(&ctx, theme, state);
    render_unsaved_modal(&ctx, theme, state);
    render_delete_profile_modal(&ctx, theme, state);
    render_clear_password_modal(&ctx, theme, state);
}

fn render_sidebar(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let hosts = state.filtered_hosts();
    let count_label = state.t_args(
        "connections.sidebar.group_all",
        &[("count", &hosts.len().to_string())],
    );
    let new_label = state.t("connections.sidebar.new_profile");
    let quick_label = state.t("connections.sidebar.quick_connect");

    egui::Panel::left("connmgr_connections_sidebar")
        .resizable(false)
        .exact_size(theme.sidebar_width())
        .frame(theme.sidebar_frame())
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                if ant_button(ui, theme, &new_label, AntButtonOptions::primary()).clicked() {
                    state.request_new_profile();
                }
                if ant_button(ui, theme, &quick_label, AntButtonOptions::default()).clicked() {
                    state.quick_connect.open = true;
                    state.quick_connect.error = None;
                }
            });

            ant_divider(ui, theme, None);
            ui.label(theme.rich_secondary(&count_label));
            ui.add_space(theme.space_xs());

            if hosts.is_empty() {
                let empty_msg = if state.search_query.trim().is_empty() {
                    state.t("connections.sidebar.empty")
                } else {
                    state.t_args(
                        "connections.sidebar.no_matches",
                        &[("query", state.search_query.trim())],
                    )
                };
                ant_empty(
                    ui,
                    theme,
                    &state.t("connections.sidebar.title"),
                    Some(&empty_msg),
                    |ui| {
                        if ant_button(ui, theme, &new_label, AntButtonOptions::primary()).clicked()
                        {
                            state.request_new_profile();
                        }
                    },
                );
                return;
            }

            ScrollArea::vertical()
                .id_salt("connmgr_host_list")
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for host in hosts {
                        let is_selected = state.selected_host_index == Some(host.index);
                        let has_pw = !host.primary_alias.is_empty()
                            && state.host_has_vault_password(&host.primary_alias);
                        let frame_resp = theme.sidebar_item_frame(is_selected).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(if is_selected {
                                    theme.rich_primary(&host.primary_alias)
                                } else {
                                    theme.rich_medium(&host.primary_alias)
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if host.is_wildcard {
                                        ant_tag(ui, theme, "*", AntSemanticColor::Warning, false);
                                    }
                                    if has_pw {
                                        let vault_badge =
                                            state.t("connections.sidebar.vault_badge");
                                        ant_tag(
                                            ui,
                                            theme,
                                            &vault_badge,
                                            AntSemanticColor::Success,
                                            false,
                                        );
                                    }
                                });
                            });
                            let sub = format_host_subtitle(
                                host.draft.user.as_deref(),
                                host.draft.hostname.as_deref(),
                                host.draft.port,
                            );
                            if !sub.is_empty() {
                                ui.label(theme.rich_secondary(&sub));
                            }
                        });
                        let resp = ui.interact(
                            frame_resp.response.rect,
                            ui.make_persistent_id(("connmgr_host_item", host.index)),
                            Sense::click(),
                        );
                        if resp.hovered() {
                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        }
                        if resp.clicked() {
                            state.request_select_host(host.index);
                        }
                        ui.add_space(theme.space_xxs());
                    }
                });
        });
}

fn render_detail(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let ctx = ui.ctx().clone();
    egui::CentralPanel::default()
        .frame(theme.detail_scroll_frame())
        .show(ui, |ui| {
            let Some((is_existing, is_wildcard, alias)) = state.editor.as_ref().map(|e| {
                (
                    e.original_index.is_some(),
                    e.is_wildcard(),
                    e.primary_alias(),
                )
            }) else {
                let title = state.t("connections.empty_detail.title");
                let subtitle = state.t("connections.empty_detail.subtitle");
                let new_label = state.t("connections.sidebar.new_profile");
                ant_empty(ui, theme, &title, Some(&subtitle), |ui| {
                    if ant_button(ui, theme, &new_label, AntButtonOptions::primary()).clicked() {
                        state.start_new_profile();
                    }
                });
                return;
            };

            let is_dirty = state.is_editor_dirty();

            let heading_text = if alias.is_empty() {
                state.t("connections.sidebar.new_profile")
            } else {
                alias.clone()
            };

            ui.horizontal_wrapped(|ui| {
                ui.label(theme.rich_heading(&heading_text));
                if is_wildcard {
                    ant_tag(
                        ui,
                        theme,
                        &state.t("connections.form.wildcard_badge"),
                        AntSemanticColor::Warning,
                        false,
                    );
                }
                if is_dirty {
                    ant_tag(
                        ui,
                        theme,
                        &state.t("connections.unsaved.title"),
                        AntSemanticColor::Info,
                        false,
                    );
                }
            });
            ui.add_space(theme.space_xs());
            ui.horizontal_wrapped(|ui| {
                if ant_button(
                    ui,
                    theme,
                    &state.t("connections.actions.connect"),
                    AntButtonOptions::primary().disabled(!is_existing || is_wildcard),
                )
                .clicked()
                {
                    state.request_connect_selected();
                }

                if ant_button(
                    ui,
                    theme,
                    &state.t("connections.actions.save"),
                    AntButtonOptions::primary(),
                )
                .clicked()
                {
                    let _ = state.save_editor_profile(false);
                }

                if ant_button(
                    ui,
                    theme,
                    &state.t("connections.actions.discard"),
                    AntButtonOptions::default().disabled(!is_dirty),
                )
                .clicked()
                {
                    state.discard_editor_changes();
                }

                if !alias.is_empty()
                    && !is_wildcard
                    && ant_button(
                        ui,
                        theme,
                        &state.t("connections.actions.copy_ssh_command"),
                        AntButtonOptions::default(),
                    )
                    .clicked()
                {
                    let cmd = format!("ssh {alias}");
                    ctx.copy_text(cmd);
                    state.banner = Some(StatusBanner {
                        severity: StatusSeverity::Success,
                        title: state.t("connections.actions.ssh_command_copied"),
                        body: None,
                    });
                }

                if is_existing
                    && ant_button(
                        ui,
                        theme,
                        &state.t("connections.actions.duplicate"),
                        AntButtonOptions::default(),
                    )
                    .clicked()
                {
                    state.request_duplicate_selected();
                }

                if is_existing
                    && ant_button(
                        ui,
                        theme,
                        &state.t("connections.actions.delete"),
                        AntButtonOptions::danger(),
                    )
                    .clicked()
                {
                    state.confirm_delete_profile = true;
                }
            });

            if is_wildcard {
                ui.add_space(theme.space_xs());
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(
                        AntAlertSeverity::Info,
                        &state.t("connections.form.wildcard_connect_hint"),
                    ),
                );
            }

            if !state.editor_validation_errors.is_empty() {
                ui.add_space(theme.space_xs());
                let joined = state.editor_validation_errors.join("\n");
                ant_alert(
                    ui,
                    theme,
                    AntAlertOptions::new(AntAlertSeverity::Error, &state.t("errors.title"))
                        .description(&joined),
                );
            }

            ui.add_space(theme.space_sm());

            let basic_label = state.t("connections.tabs.basic");
            let network_label = state.t("connections.tabs.network");
            let custom_label = state.t("connections.tabs.custom");
            let raw_label = state.t("connections.tabs.raw");

            ant_tabs(
                ui,
                theme,
                &mut state.editor_tab,
                &[
                    AntTabItem::new(ProfileEditorTab::Basic, &basic_label),
                    AntTabItem::new(ProfileEditorTab::Network, &network_label),
                    AntTabItem::new(ProfileEditorTab::Custom, &custom_label),
                    AntTabItem::new(ProfileEditorTab::Raw, &raw_label),
                ],
            );

            ScrollArea::vertical()
                .id_salt("connmgr_profile_editor_scroll")
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    match state.editor_tab {
                        ProfileEditorTab::Basic => render_basic_tab(ui, theme, state),
                        ProfileEditorTab::Network => render_network_tab(ui, theme, state),
                        ProfileEditorTab::Custom => render_custom_tab(ui, theme, state),
                        ProfileEditorTab::Raw => render_raw_tab(ui, theme, state),
                    }
                });
        });
}

fn render_basic_tab(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let alias_label = state.t("connections.form.alias");
    let alias_ph = state.t("connections.form.alias_placeholder");
    let alias_help = state.t("connections.form.alias_help");
    let hostname_label = state.t("connections.form.hostname");
    let hostname_ph = state.t("connections.form.hostname_placeholder");
    let user_label = state.t("connections.form.user");
    let user_ph = state.t("connections.form.user_placeholder");
    let port_label = state.t("connections.form.port");
    let port_ph = state.t("connections.form.port_placeholder");
    let id_label = state.t("connections.form.identity_file");
    let id_none = state.t("connections.form.identity_file_none");
    let id_custom = state.t("connections.form.custom_key_path");
    let id_only_label = state.t("connections.form.identities_only");
    let unset_label = state.t("connections.form.option_unset");
    let yes_label = state.t("common.yes");
    let no_label = state.t("common.no");
    let pw_label = state.t("connections.form.vault_password");
    let pw_ph = state.t("connections.form.vault_password_placeholder");
    let pw_badge = state.t("connections.form.password_saved_badge");
    let reveal_label = state.t("connections.form.reveal");
    let hide_label = state.t("connections.form.hide");
    let clear_label = state.t("connections.form.clear_password");

    let default_ssh_dir = ssh_keys_core::SshKeyManager::default_ssh_dir().ok();
    let discovered_choices: Vec<(String, String)> = state
        .discovered_keys
        .iter()
        .map(|k| {
            let display = format!("{} ({} {})", k.name, k.algorithm, k.bits);
            let value =
                format_identity_file_choice(&k.private_path, &k.name, default_ssh_dir.as_deref());
            (value, display)
        })
        .collect();

    let mut toggle_reveal = false;
    let mut request_clear_modal = false;

    if let Some(form) = &mut state.editor {
        let is_wildcard = form.is_wildcard();

        ant_form_item(
            ui,
            theme,
            AntFormItemOptions::new(&alias_label)
                .required(true)
                .helper_text(&alias_help),
            |ui| {
                ant_input(
                    ui,
                    theme,
                    &mut form.patterns_text,
                    AntInputOptions::default()
                        .placeholder(&alias_ph)
                        .monospace(true)
                        .desired_width(ui.available_width()),
                );
            },
        );

        ant_form_item(
            ui,
            theme,
            AntFormItemOptions::new(&hostname_label).required(!is_wildcard),
            |ui| {
                ant_input(
                    ui,
                    theme,
                    &mut form.hostname,
                    AntInputOptions::default()
                        .placeholder(&hostname_ph)
                        .monospace(true)
                        .desired_width(ui.available_width()),
                );
            },
        );

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - theme.space_md()) * 0.65);
                ant_form_item(ui, theme, AntFormItemOptions::new(&user_label), |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut form.user,
                        AntInputOptions::default()
                            .placeholder(&user_ph)
                            .desired_width(ui.available_width()),
                    );
                });
            });
            ui.add_space(theme.space_md());
            ui.vertical(|ui| {
                ant_form_item(ui, theme, AntFormItemOptions::new(&port_label), |ui| {
                    ant_input(
                        ui,
                        theme,
                        &mut form.port,
                        AntInputOptions::default()
                            .placeholder(&port_ph)
                            .monospace(true)
                            .desired_width(ui.available_width()),
                    );
                });
            });
        });

        let mut select_items: Vec<(String, &str)> = vec![(String::new(), id_none.as_str())];
        for (val, label) in &discovered_choices {
            select_items.push((val.clone(), label.as_str()));
        }
        let custom_sentinel = "__custom__".to_owned();
        let matches_known = form.identity_file.is_empty()
            || discovered_choices
                .iter()
                .any(|(v, _)| v == &form.identity_file);
        let mut selected_choice = if matches_known {
            form.identity_file.clone()
        } else {
            custom_sentinel.clone()
        };
        select_items.push((custom_sentinel.clone(), id_custom.as_str()));

        ant_form_item(ui, theme, AntFormItemOptions::new(&id_label), |ui| {
            if ant_select(
                ui,
                theme,
                "connmgr_identity_file_select",
                &mut selected_choice,
                &select_items,
                AntSelectOptions::default().width(ui.available_width()),
            ) {
                if selected_choice == custom_sentinel {
                    if matches_known {
                        form.identity_file = "~/.ssh/".to_owned();
                    }
                } else {
                    form.identity_file = selected_choice.clone();
                }
            }
            if selected_choice == custom_sentinel || !matches_known {
                ui.add_space(theme.space_xs());
                ant_input(
                    ui,
                    theme,
                    &mut form.identity_file,
                    AntInputOptions::default()
                        .monospace(true)
                        .desired_width(ui.available_width()),
                );
            }
        });

        let bool_options = [
            (None, unset_label.as_str()),
            (Some(true), yes_label.as_str()),
            (Some(false), no_label.as_str()),
        ];
        ant_form_item(ui, theme, AntFormItemOptions::new(&id_only_label), |ui| {
            ant_select(
                ui,
                theme,
                "connmgr_identities_only_select",
                &mut form.identities_only,
                &bool_options,
                AntSelectOptions::default(),
            );
        });
        ui.add_space(theme.space_sm());

        ant_form_item(ui, theme, AntFormItemOptions::new(&pw_label), |ui| {
            if form.has_stored_vault_password
                && !form.vault_password_clear
                && !form.vault_password_dirty
            {
                ant_tag(ui, theme, &pw_badge, AntSemanticColor::Success, false);
                ui.add_space(theme.space_xxs());
            }

            ui.horizontal(|ui| {
                let input_w = (ui.available_width() - theme.sidebar_width() * 0.7)
                    .max(theme.select_min_width());
                let resp = ant_input(
                    ui,
                    theme,
                    &mut form.vault_password_input,
                    AntInputOptions::default()
                        .password(!form.vault_password_revealed)
                        .placeholder(&pw_ph)
                        .desired_width(input_w),
                );
                if resp.changed() {
                    form.vault_password_dirty = true;
                    form.vault_password_clear = false;
                }

                let toggle_txt = if form.vault_password_revealed {
                    hide_label.as_str()
                } else {
                    reveal_label.as_str()
                };
                if ant_button(ui, theme, toggle_txt, AntButtonOptions::default()).clicked() {
                    toggle_reveal = true;
                }

                let has_any_pw = (form.has_stored_vault_password && !form.vault_password_clear)
                    || !form.vault_password_input.is_empty();
                if ant_button(
                    ui,
                    theme,
                    &clear_label,
                    AntButtonOptions::default().disabled(!has_any_pw),
                )
                .clicked()
                {
                    if form.has_stored_vault_password && !form.vault_password_clear {
                        request_clear_modal = true;
                    } else {
                        form.vault_password_input.zeroize();
                        form.vault_password_dirty = true;
                    }
                }
            });
        });
    }

    if toggle_reveal {
        state.reveal_or_hide_editor_password();
    }
    if request_clear_modal {
        state.confirm_clear_password = true;
    }
}

fn render_network_tab(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let proxy_label = state.t("connections.form.proxy_jump");
    let proxy_ph = state.t("connections.form.proxy_jump_placeholder");
    let proxy_cmd_label = state.t("connections.form.proxy_command");
    let proxy_cmd_ph = state.t("connections.form.proxy_command_placeholder");
    let fwd_agent_label = state.t("connections.form.forward_agent");
    let comp_label = state.t("connections.form.compression");
    let sai_label = state.t("connections.form.server_alive_interval");
    let sacm_label = state.t("connections.form.server_alive_count_max");
    let ct_label = state.t("connections.form.connect_timeout");
    let strict_label = state.t("connections.form.strict_host_key_checking");
    let strict_ph = state.t("connections.form.strict_host_key_checking_placeholder");
    let unset_label = state.t("connections.form.option_unset");
    let yes_label = state.t("common.yes");
    let no_label = state.t("common.no");
    let local_fwd_label = state.t("connections.form.local_forward");
    let local_fwd_ph = state.t("connections.form.local_forward_placeholder");
    let remote_fwd_label = state.t("connections.form.remote_forward");
    let remote_fwd_ph = state.t("connections.form.remote_forward_placeholder");
    let dyn_fwd_label = state.t("connections.form.dynamic_forward");
    let dyn_fwd_ph = state.t("connections.form.dynamic_forward_placeholder");
    let add_fwd_label = state.t("connections.form.add_forward");
    let remove_label = state.t("common.remove");

    let Some(form) = &mut state.editor else {
        return;
    };

    ant_form_item(ui, theme, AntFormItemOptions::new(&proxy_label), |ui| {
        ant_input(
            ui,
            theme,
            &mut form.proxy_jump,
            AntInputOptions::default()
                .placeholder(&proxy_ph)
                .monospace(true)
                .desired_width(ui.available_width()),
        );
    });

    ant_form_item(ui, theme, AntFormItemOptions::new(&proxy_cmd_label), |ui| {
        ant_input(
            ui,
            theme,
            &mut form.proxy_command,
            AntInputOptions::default()
                .placeholder(&proxy_cmd_ph)
                .monospace(true)
                .desired_width(ui.available_width()),
        );
    });

    let bool_options = [
        (None, unset_label.as_str()),
        (Some(true), yes_label.as_str()),
        (Some(false), no_label.as_str()),
    ];

    ui.horizontal(|ui| {
        ant_form_item(ui, theme, AntFormItemOptions::new(&fwd_agent_label), |ui| {
            ant_select(
                ui,
                theme,
                "connmgr_forward_agent_select",
                &mut form.forward_agent,
                &bool_options,
                AntSelectOptions::default(),
            );
        });
        ui.add_space(theme.space_lg());
        ant_form_item(ui, theme, AntFormItemOptions::new(&comp_label), |ui| {
            ant_select(
                ui,
                theme,
                "connmgr_compression_select",
                &mut form.compression,
                &bool_options,
                AntSelectOptions::default(),
            );
        });
    });

    ui.horizontal(|ui| {
        let field_w =
            ((ui.available_width() - theme.space_md() * 2.0) / 3.0).max(theme.control_lg());
        ant_form_item(ui, theme, AntFormItemOptions::new(&sai_label), |ui| {
            ant_input(
                ui,
                theme,
                &mut form.server_alive_interval,
                AntInputOptions::default()
                    .monospace(true)
                    .desired_width(field_w),
            );
        });
        ui.add_space(theme.space_md());
        ant_form_item(ui, theme, AntFormItemOptions::new(&sacm_label), |ui| {
            ant_input(
                ui,
                theme,
                &mut form.server_alive_count_max,
                AntInputOptions::default()
                    .monospace(true)
                    .desired_width(field_w),
            );
        });
        ui.add_space(theme.space_md());
        ant_form_item(ui, theme, AntFormItemOptions::new(&ct_label), |ui| {
            ant_input(
                ui,
                theme,
                &mut form.connect_timeout,
                AntInputOptions::default()
                    .monospace(true)
                    .desired_width(field_w),
            );
        });
    });

    ant_form_item(ui, theme, AntFormItemOptions::new(&strict_label), |ui| {
        ant_input(
            ui,
            theme,
            &mut form.strict_host_key_checking,
            AntInputOptions::default()
                .placeholder(&strict_ph)
                .monospace(true)
                .desired_width(ui.available_width()),
        );
    });

    render_forward_list(
        ui,
        theme,
        &local_fwd_label,
        &local_fwd_ph,
        &add_fwd_label,
        &remove_label,
        &mut form.local_forwards,
    );
    render_forward_list(
        ui,
        theme,
        &remote_fwd_label,
        &remote_fwd_ph,
        &add_fwd_label,
        &remove_label,
        &mut form.remote_forwards,
    );
    render_forward_list(
        ui,
        theme,
        &dyn_fwd_label,
        &dyn_fwd_ph,
        &add_fwd_label,
        &remove_label,
        &mut form.dynamic_forwards,
    );
}

fn render_forward_list(
    ui: &mut egui::Ui,
    theme: &AntTheme,
    label: &str,
    placeholder: &str,
    add_label: &str,
    remove_label: &str,
    items: &mut Vec<String>,
) {
    ant_form_item(ui, theme, AntFormItemOptions::new(label), |ui| {
        let mut remove_idx = None;
        for (idx, item) in items.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                let w =
                    (ui.available_width() - theme.control_lg() * 2.5).max(theme.select_min_width());
                ant_input(
                    ui,
                    theme,
                    item,
                    AntInputOptions::default()
                        .placeholder(placeholder)
                        .monospace(true)
                        .desired_width(w),
                );
                if ant_button(
                    ui,
                    theme,
                    remove_label,
                    AntButtonOptions::default().size(AntControlSize::Small),
                )
                .clicked()
                {
                    remove_idx = Some(idx);
                }
            });
        }
        if let Some(idx) = remove_idx {
            items.remove(idx);
        }
        if ant_button(ui, theme, add_label, AntButtonOptions::dashed()).clicked() {
            items.push(String::new());
        }
    });
}

fn render_custom_tab(ui: &mut egui::Ui, theme: &AntTheme, state: &mut AppState) {
    let heading = state.t("connections.form.custom_directives");
    let key_ph = state.t("connections.form.custom_key_placeholder");
    let val_ph = state.t("connections.form.custom_value_placeholder");
    let add_label = state.t("connections.form.add_directive");
    let remove_label = state.t("connections.form.remove_directive");

    let Some(form) = &mut state.editor else {
        return;
    };

    ui.label(theme.rich_title(&heading));
    ui.add_space(theme.space_sm());

    let mut remove_idx = None;
    for (idx, (k, v)) in form.custom_directives.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            let key_w = theme.select_min_width();
            let val_w = (ui.available_width() - key_w - theme.control_lg() * 2.5)
                .max(theme.select_min_width());
            ant_input(
                ui,
                theme,
                k,
                AntInputOptions::default()
                    .placeholder(&key_ph)
                    .monospace(true)
                    .desired_width(key_w),
            );
            ant_input(
                ui,
                theme,
                v,
                AntInputOptions::default()
                    .placeholder(&val_ph)
                    .monospace(true)
                    .desired_width(val_w),
            );
            if ant_button(
                ui,
                theme,
                &remove_label,
                AntButtonOptions::default().size(AntControlSize::Small),
            )
            .clicked()
            {
                remove_idx = Some(idx);
            }
        });
        ui.add_space(theme.space_xxs());
    }
    if let Some(idx) = remove_idx {
        form.custom_directives.remove(idx);
    }

    ui.add_space(theme.space_xs());
    if ant_button(ui, theme, &add_label, AntButtonOptions::dashed()).clicked() {
        form.custom_directives.push((String::new(), String::new()));
    }
}

fn render_raw_tab(ui: &mut egui::Ui, theme: &AntTheme, state: &AppState) {
    ant_alert(
        ui,
        theme,
        AntAlertOptions::new(
            AntAlertSeverity::Info,
            &state.t("connections.form.raw_preview_notice"),
        )
        .description(&state.t("connections.form.raw_readonly_hint")),
    );
    ui.add_space(theme.space_sm());

    match state.raw_preview_for_editor() {
        Ok(raw) => {
            theme.code_block_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(theme.rich_mono(&raw));
            });
        }
        Err(errs) => {
            let msg = errs.join("\n");
            ant_alert(
                ui,
                theme,
                AntAlertOptions::new(AntAlertSeverity::Error, &state.t("errors.title"))
                    .description(&msg),
            );
        }
    }
}

fn render_quick_connect_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.quick_connect.open {
        return;
    }

    let title = state.t("connections.quick_connect.title");
    let subtitle = state.t("connections.quick_connect.subtitle");
    let target_label = state.t("connections.quick_connect.target_label");
    let target_ph = state.t("connections.quick_connect.target_placeholder");
    let save_label = state.t("connections.quick_connect.save_as_profile");
    let connect_label = state.t("connections.quick_connect.connect_now");
    let cancel_label = state.t("common.cancel");

    let mut enter_submit = false;
    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_quick_connect_modal"),
        AntModalOptions::new(&title, &connect_label, &cancel_label).size(AntModalSize::Medium),
        |ui| {
            ui.label(theme.rich_secondary(&subtitle));
            ui.add_space(theme.space_sm());

            if let Some(err) = state.quick_connect.error.as_deref() {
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
                AntFormItemOptions::new(&target_label).required(true),
                |ui| {
                    let resp = ant_input(
                        ui,
                        theme,
                        &mut state.quick_connect.target,
                        AntInputOptions::default()
                            .placeholder(&target_ph)
                            .monospace(true)
                            .desired_width(ui.available_width()),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        enter_submit = true;
                    }
                },
            );

            ant_switch(
                ui,
                theme,
                &mut state.quick_connect.save_as_profile,
                Some(&save_label),
                false,
            );
        },
    );

    if enter_submit || res == AntModalResult::Confirmed {
        let _ = state.submit_quick_connect();
    } else if res == AntModalResult::Cancelled {
        state.quick_connect.open = false;
        state.quick_connect.error = None;
    }
}

fn render_unsaved_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if state.pending_unsaved_action.is_none() {
        return;
    }

    let alias = state
        .editor
        .as_ref()
        .map(ProfileDraftForm::primary_alias)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| state.t("connections.sidebar.new_profile"));

    let title = state.t("connections.unsaved.title");
    let body = state.t_args("connections.unsaved.body", &[("alias", &alias)]);
    let save_label = state.t("connections.unsaved.save_and_switch");
    let discard_label = state.t("connections.unsaved.discard_and_switch");
    let stay_label = state.t("connections.unsaved.stay");

    let mut discard_clicked = false;
    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_unsaved_changes_modal"),
        AntModalOptions::new(&title, &save_label, &stay_label).size(AntModalSize::Small),
        |ui| {
            ui.label(theme.rich_text(&body));
            ui.add_space(theme.space_md());
            if ant_button(ui, theme, &discard_label, AntButtonOptions::danger()).clicked() {
                discard_clicked = true;
            }
        },
    );

    if discard_clicked {
        state.resolve_unsaved_action(false);
    } else if res == AntModalResult::Confirmed {
        state.resolve_unsaved_action(true);
    } else if res == AntModalResult::Cancelled {
        state.cancel_unsaved_action();
    }
}

fn render_delete_profile_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.confirm_delete_profile {
        return;
    }

    let alias = state
        .editor
        .as_ref()
        .and_then(|e| e.original_alias.clone())
        .unwrap_or_default();
    let title = state.t("confirm.delete_profile.title");
    let body = state.t_args("confirm.delete_profile.body", &[("alias", &alias)]);
    let confirm_label = state.t("common.delete");
    let cancel_label = state.t("common.cancel");

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_delete_profile_modal"),
        AntModalOptions::new(&title, &confirm_label, &cancel_label).destructive(true),
        |ui| {
            ui.label(theme.rich_text(&body));
        },
    );

    if res == AntModalResult::Confirmed {
        let _ = state.delete_selected_profile(false);
    } else if res == AntModalResult::Cancelled {
        state.confirm_delete_profile = false;
    }
}

fn render_clear_password_modal(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    if !state.confirm_clear_password {
        return;
    }

    let alias = state
        .editor
        .as_ref()
        .and_then(|e| e.original_alias.clone())
        .unwrap_or_default();
    let title = state.t("confirm.clear_password.title");
    let body = state.t_args("confirm.clear_password.body", &[("alias", &alias)]);
    let confirm_label = state.t("common.confirm");
    let cancel_label = state.t("common.cancel");

    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_clear_password_modal"),
        AntModalOptions::new(&title, &confirm_label, &cancel_label).destructive(true),
        |ui| {
            ui.label(theme.rich_text(&body));
        },
    );

    if res == AntModalResult::Confirmed {
        state.clear_editor_vault_password();
    } else if res == AntModalResult::Cancelled {
        state.confirm_clear_password = false;
    }
}

fn format_host_subtitle(user: Option<&str>, hostname: Option<&str>, port: Option<u16>) -> String {
    let mut out = String::new();
    if let Some(u) = user
        && !u.is_empty()
    {
        out.push_str(u);
        out.push('@');
    }
    if let Some(h) = hostname {
        out.push_str(h);
    }
    if let Some(p) = port {
        if !out.is_empty() {
            out.push(':');
        }
        out.push_str(&p.to_string());
    }
    out
}

fn format_identity_file_choice(
    private_path: &std::path::Path,
    key_name: &str,
    default_ssh_dir: Option<&std::path::Path>,
) -> String {
    if default_ssh_dir.is_some_and(|dir| private_path.parent() == Some(dir)) {
        format!("~/.ssh/{key_name}")
    } else {
        private_path.display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::format_identity_file_choice;
    use std::path::Path;

    #[test]
    fn identity_file_choice_formats_default_ssh_dir_with_tilde_and_external_with_full_path() {
        let default_dir = Path::new("/home/alice/.ssh");
        assert_eq!(
            format_identity_file_choice(
                Path::new("/home/alice/.ssh/id_ed25519"),
                "id_ed25519",
                Some(default_dir),
            ),
            "~/.ssh/id_ed25519"
        );
        assert_eq!(
            format_identity_file_choice(
                Path::new("/tmp/custom-keys/id_rsa"),
                "id_rsa",
                Some(default_dir),
            ),
            "/tmp/custom-keys/id_rsa"
        );
        assert_eq!(
            format_identity_file_choice(
                Path::new("/home/alice/.ssh/id_ed25519"),
                "id_ed25519",
                None,
            ),
            "/home/alice/.ssh/id_ed25519"
        );
    }
}
