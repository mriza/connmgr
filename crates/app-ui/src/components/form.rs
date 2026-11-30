//! Ant Design Switch and Form Item components.

use egui::{CursorIcon, RichText, Sense, Ui, Vec2, emath};

use crate::theme::AntTheme;

/// Renders an Ant Design Switch toggle strictly from `theme`.
pub fn ant_switch(
    ui: &mut Ui,
    theme: &AntTheme,
    checked: &mut bool,
    label: Option<&str>,
    disabled: bool,
) -> egui::Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = theme.item_spacing_sm();

        let desired_size = theme.switch_track_size();
        let sense = if disabled {
            Sense::hover()
        } else {
            Sense::click()
        };
        let (rect, mut response) = ui.allocate_exact_size(desired_size, sense);

        if response.clicked() && !disabled {
            *checked = !*checked;
            response.mark_changed();
        }

        if response.hovered() {
            ui.ctx().set_cursor_icon(if disabled {
                CursorIcon::NotAllowed
            } else {
                CursorIcon::PointingHand
            });
        }

        let t = ui.ctx().animate_bool_responsive(response.id, *checked);
        let track_color = if disabled {
            theme.border_secondary()
        } else if *checked {
            if response.hovered() {
                theme.primary_hover()
            } else {
                theme.primary()
            }
        } else if response.hovered() {
            theme.text_tertiary()
        } else {
            theme.text_disabled()
        };

        ui.painter()
            .rect_filled(rect, theme.radius_pill(), track_color);

        let inset = theme.space_xxs() * 0.5;
        let knob_radius = (rect.height() * 0.5) - inset;
        let knob_x = emath::lerp(
            (rect.left() + inset + knob_radius)..=(rect.right() - inset - knob_radius),
            t,
        );
        let knob_center = egui::Pos2::new(knob_x, rect.center().y);
        let knob_color = if disabled {
            theme.bg_layout()
        } else {
            theme.text_on_primary()
        };
        ui.painter()
            .circle_filled(knob_center, knob_radius, knob_color);

        if response.has_focus() && !disabled {
            ui.painter().rect_stroke(
                rect.expand(theme.focus_ring_offset()),
                theme.radius_pill(),
                theme.stroke_focus(),
                egui::StrokeKind::Outside,
            );
        }

        if let Some(text) = label {
            let color = if disabled {
                theme.text_disabled()
            } else {
                theme.text_primary()
            };
            let label_resp = ui.add(
                egui::Label::new(RichText::new(text).font(theme.font_base()).color(color))
                    .sense(sense),
            );
            if label_resp.clicked() && !disabled {
                *checked = !*checked;
                response.mark_changed();
            }
        }

        response
    })
    .inner
}

/// Configuration options for [`ant_form_item`].
#[derive(Debug, Clone, Copy)]
pub struct AntFormItemOptions<'a> {
    pub label: &'a str,
    pub required: bool,
    pub optional_badge: Option<&'a str>,
    pub helper_text: Option<&'a str>,
    pub error_text: Option<&'a str>,
}

impl<'a> AntFormItemOptions<'a> {
    pub const fn new(label: &'a str) -> Self {
        Self {
            label,
            required: false,
            optional_badge: None,
            helper_text: None,
            error_text: None,
        }
    }

    pub const fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    pub const fn optional_badge(mut self, badge: &'a str) -> Self {
        self.optional_badge = Some(badge);
        self
    }

    pub const fn helper_text(mut self, text: &'a str) -> Self {
        self.helper_text = Some(text);
        self
    }

    pub const fn error_text(mut self, text: &'a str) -> Self {
        self.error_text = Some(text);
        self
    }
}

/// Renders an Ant Design Form.Item wrapper (label, required/optional indicator, control, helper, error).
pub fn ant_form_item<R>(
    ui: &mut Ui,
    theme: &AntTheme,
    opts: AntFormItemOptions<'_>,
    control: impl FnOnce(&mut Ui) -> R,
) -> R {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(theme.space_xxs(), theme.space_xxs());

        ui.horizontal(|ui| {
            if opts.required {
                ui.label(
                    RichText::new("*")
                        .font(theme.font_sm_medium())
                        .color(theme.error()),
                );
            }
            ui.label(
                RichText::new(opts.label)
                    .font(theme.font_sm_medium())
                    .color(theme.text_primary()),
            );
            if let Some(badge) = opts.optional_badge {
                ui.label(
                    RichText::new(badge)
                        .font(theme.font_xs())
                        .color(theme.text_tertiary()),
                );
            }
        });

        let inner = control(ui);

        if let Some(helper) = opts.helper_text {
            ui.label(
                RichText::new(helper)
                    .font(theme.font_xs())
                    .color(theme.text_secondary()),
            );
        }

        if let Some(err) = opts.error_text {
            ui.label(
                RichText::new(err)
                    .font(theme.font_xs())
                    .color(theme.error()),
            );
        }

        ui.add_space(theme.space_xs());
        inner
    })
    .inner
}
