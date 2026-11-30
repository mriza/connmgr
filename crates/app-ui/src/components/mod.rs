//! Reusable Ant Design UI components reading strictly from `&AntTheme`.

pub mod alert;
pub mod button;
pub mod card;
pub mod form;
pub mod input;
pub mod modal;
pub mod tabs;
pub mod tag;

pub use alert::{AntAlertOptions, AntAlertSeverity, ant_alert};
pub use button::{AntButtonOptions, AntButtonVariant, AntControlSize, ant_button};
pub use card::{AntCardOptions, ant_card, ant_card_with_header, ant_divider, ant_empty};
pub use form::{AntFormItemOptions, ant_form_item, ant_switch};
pub use input::{AntInputOptions, AntSelectOptions, ant_input, ant_select};
pub use modal::{AntModalOptions, AntModalResult, AntModalSize, ant_modal};
pub use tabs::{AntTabItem, ant_tabs};
pub use tag::{AntBadgeContent, AntSemanticColor, ant_badge, ant_tag};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::ThemeMode;
    use crate::theme::AntTheme;

    #[test]
    fn all_ant_components_render_in_light_and_dark_themes() {
        for mode in [ThemeMode::Light, ThemeMode::Dark] {
            let ctx = egui::Context::default();
            AntTheme::install_fonts(&ctx);
            let theme = AntTheme::apply(&ctx, mode);

            let mut text = String::from("prod-bastion");
            let mut selected = 0usize;
            let mut active_tab = 0usize;
            let mut switch_on = true;

            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                ant_tabs(
                    ui,
                    &theme,
                    &mut active_tab,
                    &[
                        AntTabItem::new(0, "Connections").badge(3),
                        AntTabItem::new(1, "Keys"),
                    ],
                );

                ant_alert(
                    ui,
                    &theme,
                    AntAlertOptions::new(AntAlertSeverity::Info, "Vault locked")
                        .description("Unlock to connect")
                        .closable(true),
                );

                ant_card_with_header(
                    ui,
                    &theme,
                    "Host Details",
                    |ui| {
                        ant_tag(ui, &theme, "Ed25519", AntSemanticColor::Success, true);
                    },
                    AntCardOptions::default(),
                    |ui| {
                        ant_form_item(
                            ui,
                            &theme,
                            AntFormItemOptions::new("Host")
                                .required(true)
                                .helper_text("SSH alias or hostname"),
                            |ui| {
                                ant_input(
                                    ui,
                                    &theme,
                                    &mut text,
                                    AntInputOptions::default()
                                        .placeholder("e.g. bastion")
                                        .monospace(true),
                                );
                            },
                        );

                        ant_select(
                            ui,
                            &theme,
                            "test_select",
                            &mut selected,
                            &[(0usize, "Auto"), (1usize, "Ghostty")],
                            AntSelectOptions::default(),
                        );

                        ant_switch(ui, &theme, &mut switch_on, Some("Use OS keyring"), false);
                        ant_divider(ui, &theme, Some("Actions"));

                        ui.horizontal(|ui| {
                            ant_button(ui, &theme, "Connect", AntButtonOptions::primary());
                            ant_button(
                                ui,
                                &theme,
                                "Loading",
                                AntButtonOptions::default().loading(true),
                            );
                            ant_button(ui, &theme, "Delete", AntButtonOptions::danger());
                            ant_badge(
                                ui,
                                &theme,
                                AntBadgeContent::Dot,
                                AntSemanticColor::Success,
                                Some("Ready"),
                            );
                        });
                    },
                );

                ant_card(
                    ui,
                    &theme,
                    AntCardOptions::default().elevated(true).title("Empty Card"),
                    |ui| {
                        ant_empty(ui, &theme, "No hosts", Some("Add an SSH host"), |ui| {
                            ant_button(ui, &theme, "Add Host", AntButtonOptions::primary());
                        });
                    },
                );

                let modal_res = ant_modal(
                    ui.ctx(),
                    &theme,
                    ui.make_persistent_id("test_modal"),
                    AntModalOptions::new("Delete Host", "Delete", "Cancel").destructive(true),
                    |ui| {
                        ui.label(theme.rich_text("This action cannot be undone."));
                    },
                );
                assert_eq!(modal_res, AntModalResult::Open);
            });
            output.textures_delta.clear();
        }
    }
}
