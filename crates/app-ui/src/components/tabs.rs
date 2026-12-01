//! Ant Design Tabs component.

use egui::{CursorIcon, Pos2, Sense, Ui, Vec2};

use crate::components::tag::{AntBadgeContent, AntSemanticColor, ant_badge};
use crate::theme::AntTheme;

/// Single tab entry passed to [`ant_tabs`].
#[derive(Debug, Clone, Copy)]
pub struct AntTabItem<'a, T> {
    pub value: T,
    pub label: &'a str,
    pub badge: Option<u32>,
}

impl<'a, T> AntTabItem<'a, T> {
    pub const fn new(value: T, label: &'a str) -> Self {
        Self {
            value,
            label,
            badge: None,
        }
    }

    pub const fn badge(mut self, count: u32) -> Self {
        self.badge = Some(count);
        self
    }
}

/// Renders an Ant Design horizontal tab strip strictly from `theme`.
///
/// Returns `true` if `active` changed during this frame.
pub fn ant_tabs<T: PartialEq + Clone>(
    ui: &mut Ui,
    theme: &AntTheme,
    active: &mut T,
    items: &[AntTabItem<'_, T>],
) -> bool {
    let mut changed = false;

    let bar_response = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = theme.item_spacing_md();

        for (idx, item) in items.iter().enumerate() {
            let is_active = &item.value == active;
            let font = if is_active {
                theme.font_base_medium()
            } else {
                theme.font_base()
            };

            let tab_group = ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = theme.item_spacing_xs();

                let measured = ui.painter().layout_no_wrap(
                    item.label.to_owned(),
                    font.clone(),
                    theme.text_primary(),
                );
                let label_size =
                    Vec2::new(measured.size().x, measured.size().y.max(theme.control_sm()));
                let (label_rect, _) = ui.allocate_exact_size(label_size, Sense::empty());

                if let Some(count) = item.badge {
                    let badge_color = if is_active {
                        AntSemanticColor::Primary
                    } else {
                        AntSemanticColor::Default
                    };
                    ant_badge(ui, theme, AntBadgeContent::Count(count), badge_color, None);
                }

                label_rect
            });

            let label_rect = tab_group.inner;
            let tab_rect = tab_group
                .response
                .rect
                .expand2(Vec2::new(0.0, theme.space_xxs()));
            let resp = ui.interact(
                tab_rect,
                ui.scope_id().with(("ant_tab", idx)),
                Sense::click(),
            );
            let hovered = resp.hovered();

            let color = if is_active {
                theme.primary()
            } else if hovered {
                theme.primary_hover()
            } else {
                theme.text_secondary()
            };
            let galley = ui
                .painter()
                .layout_no_wrap(item.label.to_owned(), font, color);
            let text_pos = Pos2::new(
                label_rect.left(),
                label_rect.center().y - (galley.size().y * 0.5),
            );
            ui.painter().galley(text_pos, galley, color);

            if hovered {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }

            if is_active {
                let y = tab_rect.bottom();
                ui.painter().line_segment(
                    [
                        Pos2::new(tab_rect.left(), y),
                        Pos2::new(tab_rect.right(), y),
                    ],
                    theme.stroke_tab_indicator(),
                );
            }

            if resp.clicked() && !is_active {
                *active = item.value.clone();
                changed = true;
            }
        }
    });

    let tabs_rect = bar_response.response.rect;
    let baseline_y = tabs_rect.bottom() + theme.space_xxs();
    ui.painter()
        .hline(tabs_rect.x_range(), baseline_y, theme.stroke_secondary());
    ui.add_space(theme.space_sm());

    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::ThemeMode;
    use egui::{Pos2, Shape, Vec2};

    #[test]
    fn ant_tabs_baseline_is_scoped_to_tabs_width() {
        let ctx = egui::Context::default();
        AntTheme::install_fonts(&ctx);
        let theme = AntTheme::apply(&ctx, ThemeMode::Light);
        let mut active = 0usize;

        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                Pos2::ZERO,
                Vec2::new(1000.0, 200.0),
            )),
            ..Default::default()
        };

        let mut out = ctx.run_ui(raw, |ui| {
            ant_tabs(
                ui,
                &theme,
                &mut active,
                &[
                    AntTabItem::new(0, "Connections").badge(2),
                    AntTabItem::new(1, "SSH Keys").badge(1),
                ],
            );
        });
        out.textures_delta.clear();

        let hline_max_x = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                Shape::LineSegment { points, .. }
                    if (points[0].y - points[1].y).abs() < f32::EPSILON =>
                {
                    Some(points[0].x.max(points[1].x))
                }
                _ => None,
            })
            .fold(0.0f32, f32::max);

        assert!(hline_max_x > 0.0, "expected tab baseline segment");
        assert!(
            hline_max_x < 450.0,
            "tab baseline must stay scoped to tabs width, got max_x={hline_max_x}"
        );
    }
}
