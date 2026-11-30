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
    let total_width = ui.available_width();
    let baseline_start = ui.cursor().left();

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
                let (label_rect, label_resp) = ui.allocate_exact_size(label_size, Sense::click());
                let hovered = label_resp.hovered();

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

                if let Some(count) = item.badge {
                    let badge_color = if is_active {
                        AntSemanticColor::Primary
                    } else {
                        AntSemanticColor::Default
                    };
                    ant_badge(ui, theme, AntBadgeContent::Count(count), badge_color, None);
                }

                (label_resp, hovered)
            });

            let (label_resp, label_hovered) = tab_group.inner;
            let tab_rect = tab_group
                .response
                .rect
                .expand2(Vec2::new(0.0, theme.space_xxs()));
            let resp = ui.interact(
                tab_rect,
                ui.scope_id().with(("ant_tab", idx)),
                Sense::click(),
            );
            let hovered = label_hovered || resp.hovered();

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

            if (resp.clicked() || label_resp.clicked()) && !is_active {
                *active = item.value.clone();
                changed = true;
            }
        }
    });

    let baseline_y = bar_response.response.rect.bottom() + theme.space_xxs();
    ui.painter().hline(
        baseline_start..=(baseline_start + total_width),
        baseline_y,
        theme.stroke_secondary(),
    );
    ui.add_space(theme.space_sm());

    changed
}
