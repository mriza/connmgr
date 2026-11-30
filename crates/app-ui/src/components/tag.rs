//! Ant Design Tag and Badge components.

use egui::{Color32, Frame, RichText, Sense, Stroke, Ui, Vec2};

use crate::theme::AntTheme;

/// Semantic status color categories shared by [`ant_tag`] and [`ant_badge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AntSemanticColor {
    #[default]
    Default,
    Primary,
    Success,
    Warning,
    Error,
    Info,
}

impl AntSemanticColor {
    fn palette(&self, theme: &AntTheme) -> (Color32, Color32, Stroke) {
        match self {
            Self::Default => (
                theme.bg_layout(),
                theme.text_secondary(),
                theme.stroke_base(),
            ),
            Self::Primary => (theme.primary_bg(), theme.primary(), theme.stroke_primary()),
            Self::Success => (theme.success_bg(), theme.success(), theme.stroke_success()),
            Self::Warning => (theme.warning_bg(), theme.warning(), theme.stroke_warning()),
            Self::Error => (theme.error_bg(), theme.error(), theme.stroke_error()),
            Self::Info => (theme.info_bg(), theme.info(), theme.stroke_info()),
        }
    }

    fn solid_accent(&self, theme: &AntTheme) -> Color32 {
        match self {
            Self::Default => theme.text_tertiary(),
            Self::Primary => theme.primary(),
            Self::Success => theme.success(),
            Self::Warning => theme.warning(),
            Self::Error => theme.error(),
            Self::Info => theme.info(),
        }
    }
}

/// Renders an Ant Design Tag strictly from `theme`.
///
/// Returns `true` if `closable` is enabled and the user clicked the close affordance.
pub fn ant_tag(
    ui: &mut Ui,
    theme: &AntTheme,
    label: &str,
    color: AntSemanticColor,
    closable: bool,
) -> bool {
    let (bg, fg, stroke) = color.palette(theme);
    let mut closed = false;

    Frame::new()
        .fill(bg)
        .stroke(stroke)
        .corner_radius(theme.radius_sm())
        .inner_margin(theme.margin_symmetric_sm())
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = theme.item_spacing_xs();
                ui.label(RichText::new(label).font(theme.font_xs()).color(fg));
                if closable {
                    let resp = ui.add(
                        egui::Button::new(RichText::new("×").font(theme.font_xs()).color(fg))
                            .frame(false),
                    );
                    if resp.clicked() {
                        closed = true;
                    }
                }
            });
        });

    closed
}

/// Content rendered by [`ant_badge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntBadgeContent {
    Dot,
    Count(u32),
}

/// Renders an Ant Design Badge (status dot or numeric count pill) strictly from `theme`.
pub fn ant_badge(
    ui: &mut Ui,
    theme: &AntTheme,
    content: AntBadgeContent,
    color: AntSemanticColor,
    label: Option<&str>,
) {
    let accent = color.solid_accent(theme);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = theme.item_spacing_xs();
        match content {
            AntBadgeContent::Dot => {
                let radius = theme.badge_dot_radius();
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(radius * 2.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), radius, accent);
            }
            AntBadgeContent::Count(count) => {
                let display = if count > 99 {
                    "99+".to_owned()
                } else {
                    count.to_string()
                };
                Frame::new()
                    .fill(accent)
                    .corner_radius(theme.radius_pill())
                    .inner_margin(theme.margin_symmetric_sm())
                    .show(ui, |ui| {
                        ui.set_min_size(theme.badge_min_size());
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                RichText::new(display)
                                    .font(theme.font_xs())
                                    .color(theme.text_on_primary()),
                            );
                        });
                    });
            }
        }

        if let Some(text) = label {
            ui.label(theme.rich_text(text));
        }
    });
}
