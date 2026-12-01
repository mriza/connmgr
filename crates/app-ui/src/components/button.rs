//! Ant Design Button component.

use egui::{Button, CursorIcon, FontId, Frame, RichText, Spinner, Ui, Vec2};

use crate::theme::AntTheme;

/// Standard Ant Design control height presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AntControlSize {
    Small,
    #[default]
    Middle,
    Large,
}

impl AntControlSize {
    /// Height in logical pixels from [`AntTheme`].
    pub const fn height(&self, theme: &AntTheme) -> f32 {
        match self {
            Self::Small => theme.control_sm(),
            Self::Middle => theme.control_md(),
            Self::Large => theme.control_lg(),
        }
    }

    /// Typography [`FontId`] from [`AntTheme`].
    pub fn font(&self, theme: &AntTheme) -> FontId {
        match self {
            Self::Small => theme.font_sm_medium(),
            Self::Middle | Self::Large => theme.font_base_medium(),
        }
    }
}

/// Visual variant for [`ant_button`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AntButtonVariant {
    Primary,
    #[default]
    Default,
    Dashed,
    Text,
    Link,
    Danger,
}

/// Configuration options for [`ant_button`].
#[derive(Debug, Clone, Copy)]
pub struct AntButtonOptions {
    pub variant: AntButtonVariant,
    pub size: AntControlSize,
    pub disabled: bool,
    pub loading: bool,
    pub min_width: Option<f32>,
}

impl Default for AntButtonOptions {
    fn default() -> Self {
        Self {
            variant: AntButtonVariant::Default,
            size: AntControlSize::Middle,
            disabled: false,
            loading: false,
            min_width: None,
        }
    }
}

impl AntButtonOptions {
    pub const fn primary() -> Self {
        Self {
            variant: AntButtonVariant::Primary,
            size: AntControlSize::Middle,
            disabled: false,
            loading: false,
            min_width: None,
        }
    }

    pub const fn danger() -> Self {
        Self {
            variant: AntButtonVariant::Danger,
            size: AntControlSize::Middle,
            disabled: false,
            loading: false,
            min_width: None,
        }
    }

    pub const fn text() -> Self {
        Self {
            variant: AntButtonVariant::Text,
            size: AntControlSize::Middle,
            disabled: false,
            loading: false,
            min_width: None,
        }
    }

    pub const fn link() -> Self {
        Self {
            variant: AntButtonVariant::Link,
            size: AntControlSize::Middle,
            disabled: false,
            loading: false,
            min_width: None,
        }
    }

    pub const fn dashed() -> Self {
        Self {
            variant: AntButtonVariant::Dashed,
            size: AntControlSize::Middle,
            disabled: false,
            loading: false,
            min_width: None,
        }
    }

    pub const fn size(mut self, size: AntControlSize) -> Self {
        self.size = size;
        self
    }

    pub const fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub const fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }

    pub const fn min_width(mut self, width: f32) -> Self {
        self.min_width = Some(width);
        self
    }
}

/// Renders an Ant Design-styled button strictly from `theme`.
pub fn ant_button(
    ui: &mut Ui,
    theme: &AntTheme,
    label: &str,
    opts: AntButtonOptions,
) -> egui::Response {
    let height = opts.size.height(theme);
    let font = opts.size.font(theme);
    let interactive = !opts.disabled && !opts.loading;

    let (rest_fill, hover_fill, active_fill, rest_stroke, hover_stroke, active_stroke, fg_color) =
        match opts.variant {
            AntButtonVariant::Primary => (
                theme.primary(),
                theme.primary_hover(),
                theme.primary_active(),
                theme.stroke_primary(),
                theme.stroke_primary_hover(),
                theme.stroke_with_color(theme.primary_active()),
                theme.text_on_primary(),
            ),
            AntButtonVariant::Default | AntButtonVariant::Dashed => (
                theme.bg_container(),
                theme.bg_container(),
                theme.bg_container(),
                theme.stroke_base(),
                theme.stroke_primary_hover(),
                theme.stroke_with_color(theme.primary_active()),
                theme.text_primary(),
            ),
            AntButtonVariant::Text => (
                theme.transparent(),
                theme.bg_layout(),
                theme.border_secondary(),
                theme.stroke_none(),
                theme.stroke_none(),
                theme.stroke_none(),
                theme.text_primary(),
            ),
            AntButtonVariant::Link => (
                theme.transparent(),
                theme.transparent(),
                theme.transparent(),
                theme.stroke_none(),
                theme.stroke_none(),
                theme.stroke_none(),
                theme.primary(),
            ),
            AntButtonVariant::Danger => (
                theme.error(),
                theme.error_hover(),
                theme.error_active(),
                theme.stroke_error(),
                theme.stroke_with_color(theme.error_hover()),
                theme.stroke_with_color(theme.error_active()),
                theme.text_on_primary(),
            ),
        };

    let effective_fg = if opts.disabled {
        theme.text_disabled()
    } else {
        fg_color
    };

    let min_size = match opts.min_width {
        Some(w) => Vec2::new(w, height),
        None => theme.button_min_size(height),
    };

    let is_dashed = opts.variant == AntButtonVariant::Dashed;
    let is_frameless = matches!(
        opts.variant,
        AntButtonVariant::Text | AntButtonVariant::Link
    );

    let response = ui
        .scope(|ui| {
            let style = ui.style_mut();
            if opts.disabled {
                // Keep exact Ant Design disabled tokens without double-multiplying opacity.
                theme.use_explicit_disabled_tokens(style);
            }
            style.spacing.button_padding = Vec2::new(theme.space_md(), theme.space_xxs());
            let widgets = &mut style.visuals.widgets;

            widgets.noninteractive.weak_bg_fill = if is_frameless {
                theme.transparent()
            } else if opts.disabled {
                theme.bg_layout()
            } else {
                rest_fill
            };
            widgets.noninteractive.bg_fill = widgets.noninteractive.weak_bg_fill;
            widgets.noninteractive.bg_stroke = if is_dashed || is_frameless {
                theme.stroke_none()
            } else if opts.disabled {
                theme.stroke_secondary()
            } else {
                rest_stroke
            };
            widgets.noninteractive.fg_stroke = theme.stroke_with_color(effective_fg);
            widgets.noninteractive.corner_radius = theme.radius_md();

            widgets.inactive.weak_bg_fill = rest_fill;
            widgets.inactive.bg_fill = rest_fill;
            widgets.inactive.bg_stroke = if is_dashed {
                theme.stroke_none()
            } else {
                rest_stroke
            };
            widgets.inactive.fg_stroke = theme.stroke_with_color(effective_fg);
            widgets.inactive.corner_radius = theme.radius_md();

            widgets.hovered.weak_bg_fill = hover_fill;
            widgets.hovered.bg_fill = hover_fill;
            widgets.hovered.bg_stroke = if is_dashed {
                theme.stroke_none()
            } else {
                hover_stroke
            };
            widgets.hovered.fg_stroke = theme.stroke_with_color(match opts.variant {
                AntButtonVariant::Default | AntButtonVariant::Dashed => theme.primary_hover(),
                AntButtonVariant::Link => theme.primary_hover(),
                _ => effective_fg,
            });
            widgets.hovered.corner_radius = theme.radius_md();

            widgets.active.weak_bg_fill = active_fill;
            widgets.active.bg_fill = active_fill;
            widgets.active.bg_stroke = if is_dashed {
                theme.stroke_none()
            } else {
                active_stroke
            };
            widgets.active.fg_stroke = theme.stroke_with_color(match opts.variant {
                AntButtonVariant::Default | AntButtonVariant::Dashed => theme.primary_active(),
                AntButtonVariant::Link => theme.primary_active(),
                _ => effective_fg,
            });
            widgets.active.corner_radius = theme.radius_md();

            let frame_visible = !is_frameless;

            if opts.loading {
                let loading_text = RichText::new(label).font(font.clone()).color(effective_fg);
                let loading_fill = theme.loading_fill(rest_fill);
                let frame_stroke = if is_dashed {
                    theme.stroke_none()
                } else {
                    rest_stroke
                };
                let resp = Frame::new()
                    .fill(loading_fill)
                    .stroke(frame_stroke)
                    .corner_radius(theme.radius_md())
                    .inner_margin(theme.margin_symmetric_md())
                    .show(ui, |ui| {
                        ui.set_min_size(Vec2::new(
                            min_size.x,
                            (min_size.y - theme.space_xs()).max(font.size),
                        ));
                        ui.horizontal_centered(|ui| {
                            ui.add(Spinner::new().size(font.size).color(effective_fg));
                            ui.label(loading_text);
                        });
                    })
                    .response;
                if is_dashed {
                    theme.paint_dashed_rect(
                        ui.painter(),
                        resp.rect,
                        theme.radius_md(),
                        rest_stroke,
                    );
                }
                resp
            } else {
                let mut text = RichText::new(label).font(font);
                if opts.disabled {
                    text = text.color(effective_fg);
                }
                let button = Button::new(text)
                    .min_size(min_size)
                    .corner_radius(theme.radius_md())
                    .frame(frame_visible);
                let resp = ui.add_enabled(interactive, button);
                if is_dashed {
                    let dashed_stroke = if opts.disabled {
                        theme.stroke_secondary()
                    } else if resp.is_pointer_button_down_on() {
                        active_stroke
                    } else if resp.hovered() {
                        hover_stroke
                    } else {
                        rest_stroke
                    };
                    theme.paint_dashed_rect(
                        ui.painter(),
                        resp.rect,
                        theme.radius_md(),
                        dashed_stroke,
                    );
                }
                if opts.disabled && resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::NotAllowed);
                } else if interactive && resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                resp
            }
        })
        .inner;

    if response.has_focus() && interactive {
        ui.painter().rect_stroke(
            response.rect.expand(theme.focus_ring_offset()),
            theme.radius_md(),
            theme.stroke_focus(),
            egui::StrokeKind::Outside,
        );
    }

    response
}
