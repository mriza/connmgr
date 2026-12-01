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

    #[test]
    fn ant_badge_count_hugs_content_inside_wide_row() {
        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);

        let mut badge_width = 0.0;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_min_width(600.0);
            ui.horizontal(|ui| {
                ui.label(theme.rich_text("Connections"));
                let resp = ant_badge(
                    ui,
                    &theme,
                    AntBadgeContent::Count(3),
                    AntSemanticColor::Primary,
                    None,
                );
                badge_width = resp.rect.width();
            });
        });
        output.textures_delta.clear();

        assert!(
            badge_width >= theme.badge_min_size().x && badge_width < 48.0,
            "count badge should hug its content instead of expanding across row; got width {badge_width}"
        );
    }

    #[test]
    fn ant_tabs_hover_and_click_activate_target_tab() {
        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);
        let mut active_tab = 0usize;

        let mut first_out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_min_width(400.0);
            ant_tabs(
                ui,
                &theme,
                &mut active_tab,
                &[
                    AntTabItem::new(0, "Connections").badge(3),
                    AntTabItem::new(1, "Keys"),
                ],
            );
        });
        let second_tab_pos = first_out
            .shapes
            .iter()
            .find_map(|cs| match &cs.shape {
                egui::Shape::Text(t) if t.galley.text() == "Keys" => {
                    Some(cs.shape.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("second tab label should be painted");
        first_out.textures_delta.clear();

        // Point inside the second tab ("Keys").
        let hover_input = egui::RawInput {
            events: vec![egui::Event::PointerMoved(second_tab_pos)],
            ..Default::default()
        };
        let mut hover_out = ctx.run_ui(hover_input, |ui| {
            ui.set_min_width(400.0);
            ant_tabs(
                ui,
                &theme,
                &mut active_tab,
                &[
                    AntTabItem::new(0, "Connections").badge(3),
                    AntTabItem::new(1, "Keys"),
                ],
            );
        });
        assert_eq!(
            hover_out.platform_output.cursor_icon,
            egui::CursorIcon::PointingHand,
            "hovering second tab should show pointing hand cursor"
        );
        let has_hover_text_color = hover_out.shapes.iter().any(|cs| {
            matches!(
                &cs.shape,
                egui::Shape::Text(t) if t.override_text_color == Some(theme.primary_hover())
                    || t.galley.rows.iter().any(|r| r.visuals.mesh.vertices.iter().any(|v| v.color == theme.primary_hover()))
            )
        });
        assert!(
            has_hover_text_color,
            "hovering inactive tab should paint label with theme.primary_hover()"
        );
        hover_out.textures_delta.clear();

        // Click the second tab.
        let press_input = egui::RawInput {
            events: vec![
                egui::Event::PointerMoved(second_tab_pos),
                egui::Event::PointerButton {
                    pos: second_tab_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..Default::default()
        };
        let mut press_out = ctx.run_ui(press_input, |ui| {
            ui.set_min_width(400.0);
            ant_tabs(
                ui,
                &theme,
                &mut active_tab,
                &[
                    AntTabItem::new(0, "Connections").badge(3),
                    AntTabItem::new(1, "Keys"),
                ],
            );
        });
        press_out.textures_delta.clear();

        let release_input = egui::RawInput {
            events: vec![
                egui::Event::PointerMoved(second_tab_pos),
                egui::Event::PointerButton {
                    pos: second_tab_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..Default::default()
        };
        let mut release_out = ctx.run_ui(release_input, |ui| {
            ui.set_min_width(400.0);
            ant_tabs(
                ui,
                &theme,
                &mut active_tab,
                &[
                    AntTabItem::new(0, "Connections").badge(3),
                    AntTabItem::new(1, "Keys"),
                ],
            );
        });
        release_out.textures_delta.clear();
        assert_eq!(
            active_tab, 1,
            "clicking second tab should switch active tab"
        );
    }

    #[test]
    fn dashed_button_and_disabled_controls_render_cleanly() {
        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);

        let mut dashed_out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ant_button(ui, &theme, "Dashed Action", AntButtonOptions::dashed());
        });
        let dash_segments = dashed_out
            .shapes
            .iter()
            .filter(|cs| matches!(cs.shape, egui::Shape::LineSegment { .. }))
            .count();
        assert!(
            dash_segments >= 4,
            "dashed button should paint multiple dashed line segments, got {dash_segments}"
        );
        dashed_out.textures_delta.clear();

        let mut disabled_text = String::from("readonly-host");
        let mut disabled_out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ant_button(
                ui,
                &theme,
                "Disabled",
                AntButtonOptions::default().disabled(true),
            );
            ant_input(
                ui,
                &theme,
                &mut disabled_text,
                AntInputOptions::default().disabled(true),
            );
        });
        let expected_alpha = theme.text_disabled().a();
        let text_alphas: Vec<u8> = disabled_out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::Shape::Text(t) => t
                    .galley
                    .rows
                    .first()
                    .and_then(|r| r.visuals.mesh.vertices.first())
                    .map(|v| v.color.a()),
                _ => None,
            })
            .collect();
        assert!(
            !text_alphas.is_empty() && text_alphas.iter().all(|&a| a >= expected_alpha),
            "disabled button/input text alpha must not be double-dimmed below {}; got {:?}",
            expected_alpha,
            text_alphas
        );
        disabled_out.textures_delta.clear();
    }

    #[test]
    fn ant_modal_close_button_is_disabled_while_confirm_loading() {
        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);

        let modal_id = egui::Id::unique("loading_modal_test");
        let mut modal_rect = egui::Rect::NOTHING;
        let mut first_out = ctx.run_pass(egui::RawInput::default(), |ctx| {
            let res = ant_modal(
                ctx,
                &theme,
                modal_id,
                AntModalOptions::new("Connecting", "Save", "Cancel").confirm_loading(true),
                |ui| {
                    modal_rect = ui.max_rect();
                    ui.label(theme.rich_text("Please wait..."));
                },
            );
            assert_eq!(res, AntModalResult::Open);
        });
        first_out.textures_delta.clear();

        // Click near top-right header where the "×" button sits.
        let close_pos = egui::pos2(modal_rect.right() - 8.0, modal_rect.top() - 28.0);
        let click_input = egui::RawInput {
            events: vec![
                egui::Event::PointerMoved(close_pos),
                egui::Event::PointerButton {
                    pos: close_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::PointerButton {
                    pos: close_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..Default::default()
        };
        let mut res_after_click = AntModalResult::Open;
        let mut click_out = ctx.run_pass(click_input, |ctx| {
            res_after_click = ant_modal(
                ctx,
                &theme,
                modal_id,
                AntModalOptions::new("Connecting", "Save", "Cancel").confirm_loading(true),
                |ui| {
                    ui.label(theme.rich_text("Please wait..."));
                },
            );
        });
        click_out.textures_delta.clear();
        assert_eq!(
            res_after_click,
            AntModalResult::Open,
            "close button must remain non-interactive while confirm_loading is true"
        );
    }
}
