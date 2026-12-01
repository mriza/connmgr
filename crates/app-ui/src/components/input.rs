//! Ant Design Input and Select components.

use egui::{ComboBox, TextEdit, Ui, Vec2};

use crate::components::button::AntControlSize;
use crate::theme::AntTheme;

/// Configuration options for [`ant_input`].
#[derive(Debug, Clone, Copy)]
pub struct AntInputOptions<'a> {
    pub placeholder: &'a str,
    pub password: bool,
    pub multiline: bool,
    pub monospace: bool,
    pub error: bool,
    pub disabled: bool,
    pub desired_width: Option<f32>,
    pub size: AntControlSize,
    pub rows: usize,
}

impl<'a> Default for AntInputOptions<'a> {
    fn default() -> Self {
        Self {
            placeholder: "",
            password: false,
            multiline: false,
            monospace: false,
            error: false,
            disabled: false,
            desired_width: None,
            size: AntControlSize::Middle,
            rows: 4,
        }
    }
}

impl<'a> AntInputOptions<'a> {
    pub fn placeholder(mut self, placeholder: &'a str) -> Self {
        self.placeholder = placeholder;
        self
    }

    pub const fn password(mut self, password: bool) -> Self {
        self.password = password;
        self
    }

    pub const fn multiline(mut self, multiline: bool) -> Self {
        self.multiline = multiline;
        self
    }

    pub const fn monospace(mut self, monospace: bool) -> Self {
        self.monospace = monospace;
        self
    }

    pub const fn error(mut self, error: bool) -> Self {
        self.error = error;
        self
    }

    pub const fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub const fn desired_width(mut self, width: f32) -> Self {
        self.desired_width = Some(width);
        self
    }

    pub const fn size(mut self, size: AntControlSize) -> Self {
        self.size = size;
        self
    }

    pub const fn rows(mut self, rows: usize) -> Self {
        self.rows = rows;
        self
    }
}

/// Renders an Ant Design-styled text input strictly from `theme`.
pub fn ant_input(
    ui: &mut Ui,
    theme: &AntTheme,
    value: &mut String,
    opts: AntInputOptions<'_>,
) -> egui::Response {
    let height = opts.size.height(theme);
    let font = if opts.monospace {
        theme.font_mono_base()
    } else {
        theme.font_base()
    };

    ui.scope(|ui| {
        if opts.disabled {
            // Keep exact Ant Design disabled tokens without double-multiplying opacity.
            theme.use_explicit_disabled_tokens(ui.style_mut());
        }
        let widgets = &mut ui.style_mut().visuals.widgets;
        let idle_stroke = if opts.error {
            theme.stroke_error()
        } else {
            theme.stroke_base()
        };
        let active_stroke = if opts.error {
            theme.stroke_error()
        } else {
            theme.stroke_primary()
        };

        widgets.inactive.bg_stroke = idle_stroke;
        widgets.inactive.corner_radius = theme.radius_md();
        widgets.hovered.bg_stroke = if opts.error {
            theme.stroke_error()
        } else {
            theme.stroke_primary_hover()
        };
        widgets.hovered.corner_radius = theme.radius_md();
        widgets.active.bg_stroke = active_stroke;
        widgets.active.corner_radius = theme.radius_md();
        widgets.noninteractive.bg_stroke = theme.stroke_secondary();
        widgets.noninteractive.corner_radius = theme.radius_md();

        let mut edit = if opts.multiline {
            TextEdit::multiline(value).desired_rows(opts.rows)
        } else {
            TextEdit::singleline(value)
        };

        edit = edit
            .password(opts.password)
            .font(font)
            .text_color(if opts.disabled {
                theme.text_disabled()
            } else {
                theme.text_primary()
            })
            .background_color(if opts.disabled {
                theme.bg_layout()
            } else {
                theme.bg_container()
            })
            .margin(theme.margin_symmetric_md())
            .min_size(Vec2::new(0.0, height))
            .interactive(!opts.disabled);

        if !opts.placeholder.is_empty() {
            edit = edit.hint_text(theme.rich_secondary(opts.placeholder));
        }

        if let Some(width) = opts.desired_width {
            edit = edit.desired_width(width);
        }

        ui.add_enabled(!opts.disabled, edit)
    })
    .inner
}

/// Configuration options for [`ant_select`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AntSelectOptions {
    pub width: Option<f32>,
    pub disabled: bool,
    pub size: AntControlSize,
}

impl AntSelectOptions {
    pub const fn width(mut self, width: f32) -> Self {
        self.width = Some(width);
        self
    }

    pub const fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub const fn size(mut self, size: AntControlSize) -> Self {
        self.size = size;
        self
    }
}

/// Renders an Ant Design-styled dropdown selector strictly from `theme`.
///
/// Returns `true` if `selected` changed during this frame.
pub fn ant_select<T: PartialEq + Clone>(
    ui: &mut Ui,
    theme: &AntTheme,
    id_salt: impl egui::AsIdSalt,
    selected: &mut T,
    options: &[(T, &str)],
    opts: AntSelectOptions,
) -> bool {
    let selected_label = options
        .iter()
        .find(|(val, _)| val == selected)
        .map(|(_, label)| *label)
        .unwrap_or("");

    let width = opts.width.unwrap_or_else(|| theme.select_min_width());
    let mut changed = false;

    ui.scope(|ui| {
        ui.style_mut().spacing.interact_size.y = opts.size.height(theme);
        let widgets = &mut ui.style_mut().visuals.widgets;
        widgets.inactive.weak_bg_fill = theme.bg_container();
        widgets.inactive.bg_stroke = theme.stroke_base();
        widgets.inactive.corner_radius = theme.radius_md();
        widgets.hovered.weak_bg_fill = theme.bg_container();
        widgets.hovered.bg_stroke = theme.stroke_primary_hover();
        widgets.hovered.corner_radius = theme.radius_md();
        widgets.open.weak_bg_fill = theme.bg_elevated();
        widgets.open.bg_stroke = theme.stroke_primary();
        widgets.open.corner_radius = theme.radius_md();

        ui.add_enabled_ui(!opts.disabled, |ui| {
            ComboBox::from_id_salt(id_salt)
                .width(width)
                .selected_text(theme.rich_text(selected_label))
                .show_ui(ui, |ui| {
                    for (value, label) in options {
                        let is_selected = value == selected;
                        if ui
                            .selectable_label(is_selected, theme.rich_text(*label))
                            .clicked()
                            && !is_selected
                        {
                            *selected = value.clone();
                            changed = true;
                        }
                    }
                });
        });
    });

    changed
}
