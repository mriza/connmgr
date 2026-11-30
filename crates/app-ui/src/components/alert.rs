//! Ant Design Alert banner component.

use egui::{Align, Color32, Frame, Layout, RichText, Sense, Stroke, Ui, Vec2};

use crate::components::button::{AntButtonOptions, AntControlSize, ant_button};
use crate::theme::AntTheme;

/// Severity level for [`ant_alert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AntAlertSeverity {
    #[default]
    Info,
    Success,
    Warning,
    Error,
}

impl AntAlertSeverity {
    fn palette(&self, theme: &AntTheme) -> (Color32, Color32, Stroke, &'static str) {
        match self {
            Self::Info => (theme.info_bg(), theme.info(), theme.stroke_info(), "i"),
            Self::Success => (
                theme.success_bg(),
                theme.success(),
                theme.stroke_success(),
                "✓",
            ),
            Self::Warning => (
                theme.warning_bg(),
                theme.warning(),
                theme.stroke_warning(),
                "!",
            ),
            Self::Error => (theme.error_bg(), theme.error(), theme.stroke_error(), "×"),
        }
    }
}

/// Configuration options for [`ant_alert`].
#[derive(Debug, Clone, Copy)]
pub struct AntAlertOptions<'a> {
    pub severity: AntAlertSeverity,
    pub message: &'a str,
    pub description: Option<&'a str>,
    pub closable: bool,
}

impl<'a> AntAlertOptions<'a> {
    pub const fn new(severity: AntAlertSeverity, message: &'a str) -> Self {
        Self {
            severity,
            message,
            description: None,
            closable: false,
        }
    }

    pub const fn description(mut self, description: &'a str) -> Self {
        self.description = Some(description);
        self
    }

    pub const fn closable(mut self, closable: bool) -> Self {
        self.closable = closable;
        self
    }
}

/// Renders an Ant Design Alert banner strictly from `theme`.
///
/// Returns `true` if `closable` is true and the user dismissed the alert.
pub fn ant_alert(ui: &mut Ui, theme: &AntTheme, opts: AntAlertOptions<'_>) -> bool {
    let (bg, accent, stroke, glyph) = opts.severity.palette(theme);
    let mut dismissed = false;

    Frame::new()
        .fill(bg)
        .stroke(stroke)
        .corner_radius(theme.radius_lg())
        .inner_margin(theme.margin_symmetric_lg())
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let badge_dim = theme.font_lg().size;
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(badge_dim), Sense::hover());
                ui.painter()
                    .circle_filled(icon_rect.center(), badge_dim * 0.5, accent);
                ui.painter().text(
                    icon_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    glyph,
                    theme.font_xs(),
                    theme.text_on_primary(),
                );

                ui.add_space(theme.space_xs());

                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(opts.message)
                            .font(theme.font_base_medium())
                            .color(theme.text_primary()),
                    );
                    if let Some(desc) = opts.description {
                        ui.add_space(theme.space_xxs());
                        ui.label(theme.rich_secondary(desc));
                    }
                });

                if opts.closable {
                    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                        if ant_button(
                            ui,
                            theme,
                            "×",
                            AntButtonOptions::text().size(AntControlSize::Small),
                        )
                        .clicked()
                        {
                            dismissed = true;
                        }
                    });
                }
            });
        });

    dismissed
}
