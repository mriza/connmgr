//! Ant Design Card, Empty state, and Divider components.

use egui::{Align, Frame, InnerResponse, Layout, Pos2, Rect, Sense, Ui, Vec2};

use crate::theme::AntTheme;

/// Configuration options for [`ant_card`] and [`ant_card_with_header`].
#[derive(Debug, Clone, Copy)]
pub struct AntCardOptions<'a> {
    pub title: Option<&'a str>,
    pub bordered: bool,
    pub elevated: bool,
    pub padded: bool,
}

impl Default for AntCardOptions<'_> {
    fn default() -> Self {
        Self {
            title: None,
            bordered: true,
            elevated: false,
            padded: true,
        }
    }
}

impl<'a> AntCardOptions<'a> {
    pub const fn title(mut self, title: &'a str) -> Self {
        self.title = Some(title);
        self
    }

    pub const fn bordered(mut self, bordered: bool) -> Self {
        self.bordered = bordered;
        self
    }

    pub const fn elevated(mut self, elevated: bool) -> Self {
        self.elevated = elevated;
        self
    }

    pub const fn padded(mut self, padded: bool) -> Self {
        self.padded = padded;
        self
    }
}

/// Renders an Ant Design Card surface strictly from `theme`.
pub fn ant_card<R>(
    ui: &mut Ui,
    theme: &AntTheme,
    opts: AntCardOptions<'_>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    let title = opts.title;
    render_card_frame(ui, theme, opts, |ui| {
        if let Some(title_text) = title {
            ui.add_sized(
                Vec2::new(ui.available_width(), theme.card_header_min_height()),
                egui::Label::new(theme.rich_title(title_text)),
            );
            ant_divider(ui, theme, None);
            ui.add_space(theme.space_xs());
        }
        add_contents(ui)
    })
}

/// Renders an Ant Design Card with a title and right-aligned header action slot.
pub fn ant_card_with_header<R>(
    ui: &mut Ui,
    theme: &AntTheme,
    title: &str,
    extra: impl FnOnce(&mut Ui),
    opts: AntCardOptions<'_>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    render_card_frame(ui, theme, opts, |ui| {
        ui.horizontal(|ui| {
            ui.label(theme.rich_title(title));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                extra(ui);
            });
        });
        ui.add_space(theme.space_xs());
        ant_divider(ui, theme, None);
        ui.add_space(theme.space_xs());
        add_contents(ui)
    })
}

fn render_card_frame<R>(
    ui: &mut Ui,
    theme: &AntTheme,
    opts: AntCardOptions<'_>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    // Follow surface-separation discipline: never stack border + shadow + distinct fill at full strength.
    let (fill, stroke, shadow) = if opts.elevated {
        (
            theme.bg_elevated(),
            theme.stroke_none(),
            theme.shadow_card(),
        )
    } else if opts.bordered {
        (
            theme.bg_container(),
            theme.stroke_secondary(),
            theme.shadow_none(),
        )
    } else {
        (
            theme.bg_container(),
            theme.stroke_none(),
            theme.shadow_none(),
        )
    };

    let margin = if opts.padded {
        theme.margin_md()
    } else {
        theme.margin_none()
    };

    Frame::new()
        .fill(fill)
        .stroke(stroke)
        .shadow(shadow)
        .corner_radius(theme.radius_lg())
        .inner_margin(margin)
        .show(ui, add_contents)
}

/// Renders an Ant Design horizontal divider, optionally with a centered label.
pub fn ant_divider(ui: &mut Ui, theme: &AntTheme, label: Option<&str>) {
    ui.add_space(theme.space_xs());
    let width = ui.available_width();
    match label {
        None => {
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(width, theme.divider_thickness()), Sense::hover());
            ui.painter()
                .hline(rect.x_range(), rect.center().y, theme.stroke_secondary());
        }
        Some(text) => {
            ui.horizontal(|ui| {
                let label_galley = ui.painter().layout_no_wrap(
                    text.to_owned(),
                    theme.font_sm(),
                    theme.text_secondary(),
                );
                let text_w = label_galley.size().x;
                let gap = theme.space_sm();
                let line_w = ((width - text_w - gap * 2.0) * 0.5).max(theme.space_md());

                let (left_rect, _) =
                    ui.allocate_exact_size(Vec2::new(line_w, theme.control_sm()), Sense::hover());
                ui.painter().hline(
                    left_rect.x_range(),
                    left_rect.center().y,
                    theme.stroke_secondary(),
                );

                ui.label(theme.rich_secondary(text));

                let (right_rect, _) =
                    ui.allocate_exact_size(Vec2::new(line_w, theme.control_sm()), Sense::hover());
                ui.painter().hline(
                    right_rect.x_range(),
                    right_rect.center().y,
                    theme.stroke_secondary(),
                );
            });
        }
    }
    ui.add_space(theme.space_xs());
}

/// Renders an Ant Design Empty state placeholder with a subtle tray icon, message, and CTA slot.
pub fn ant_empty(
    ui: &mut Ui,
    theme: &AntTheme,
    title: &str,
    description: Option<&str>,
    action: impl FnOnce(&mut Ui),
) {
    ui.vertical_centered(|ui| {
        ui.set_max_width(theme.empty_max_width());
        ui.add_space(theme.space_lg());

        let icon_dim = theme.empty_icon_size();
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(icon_dim), Sense::hover());
        paint_empty_tray_icon(ui, theme, rect);

        ui.add_space(theme.space_sm());
        ui.label(theme.rich_title(title));

        if let Some(desc) = description {
            ui.add_space(theme.space_xxs());
            ui.label(theme.rich_secondary(desc));
        }

        ui.add_space(theme.space_md());
        action(ui);
        ui.add_space(theme.space_lg());
    });
}

fn paint_empty_tray_icon(ui: &Ui, theme: &AntTheme, rect: Rect) {
    let painter = ui.painter();
    let pad = rect.width() * 0.15;
    let box_rect = rect.shrink(pad);
    let mid_y = box_rect.center().y;
    let stroke = theme.stroke_with_color(theme.text_tertiary());

    painter.rect(
        box_rect,
        theme.radius_md(),
        theme.bg_layout(),
        stroke,
        egui::StrokeKind::Inside,
    );
    painter.line_segment(
        [
            Pos2::new(box_rect.left(), mid_y),
            Pos2::new(box_rect.right(), mid_y),
        ],
        stroke,
    );
}
