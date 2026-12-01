//! Ant Design Modal dialog component.

use egui::{Align, Context, Frame, Id, Key, Layout, ScrollArea, Ui};

use crate::components::button::{AntButtonOptions, AntButtonVariant, ant_button};
use crate::components::card::ant_divider;
use crate::theme::AntTheme;

/// Width presets for [`ant_modal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AntModalSize {
    #[default]
    Small,
    Medium,
}

impl AntModalSize {
    const fn width(&self, theme: &AntTheme) -> f32 {
        match self {
            Self::Small => theme.modal_width_sm(),
            Self::Medium => theme.modal_width_md(),
        }
    }
}

/// Configuration options for [`ant_modal`].
#[derive(Debug, Clone, Copy)]
pub struct AntModalOptions<'a> {
    pub title: &'a str,
    pub confirm_label: &'a str,
    pub cancel_label: &'a str,
    pub size: AntModalSize,
    pub destructive: bool,
    pub confirm_disabled: bool,
    pub confirm_loading: bool,
}

impl<'a> AntModalOptions<'a> {
    pub const fn new(title: &'a str, confirm_label: &'a str, cancel_label: &'a str) -> Self {
        Self {
            title,
            confirm_label,
            cancel_label,
            size: AntModalSize::Small,
            destructive: false,
            confirm_disabled: false,
            confirm_loading: false,
        }
    }

    pub const fn size(mut self, size: AntModalSize) -> Self {
        self.size = size;
        self
    }

    pub const fn destructive(mut self, destructive: bool) -> Self {
        self.destructive = destructive;
        self
    }

    pub const fn confirm_disabled(mut self, disabled: bool) -> Self {
        self.confirm_disabled = disabled;
        self
    }

    pub const fn confirm_loading(mut self, loading: bool) -> Self {
        self.confirm_loading = loading;
        self
    }
}

/// Outcome returned from [`ant_modal`] each frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntModalResult {
    Open,
    Confirmed,
    Cancelled,
}

/// Renders a centered blocking Ant Design Modal strictly from `theme`.
///
/// Destructive modals disable Escape and backdrop-click dismissal so the user
/// must explicitly choose Cancel or the destructive confirmation button.
pub fn ant_modal(
    ctx: &Context,
    theme: &AntTheme,
    id: Id,
    opts: AntModalOptions<'_>,
    body: impl FnOnce(&mut Ui),
) -> AntModalResult {
    let width = opts.size.width(theme);
    let max_body_height = (ctx.content_rect().height() * 0.6).max(theme.topbar_height());
    let mut result = AntModalResult::Open;

    let frame = Frame::new()
        .fill(theme.bg_elevated())
        .stroke(theme.stroke_base())
        .corner_radius(theme.radius_lg())
        .shadow(theme.shadow_elevated())
        .inner_margin(theme.margin_lg());

    let modal_resp = egui::Modal::new(id)
        .backdrop_color(theme.backdrop_scrim())
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.set_max_width(width);

            ui.horizontal(|ui| {
                ui.label(theme.rich_heading(opts.title));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ant_button(
                        ui,
                        theme,
                        "×",
                        AntButtonOptions::text().disabled(opts.confirm_loading),
                    )
                    .clicked()
                        && !opts.confirm_loading
                    {
                        result = AntModalResult::Cancelled;
                    }
                });
            });

            ant_divider(ui, theme, None);

            ScrollArea::vertical()
                .max_height(max_body_height)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    body(ui);
                });

            ant_divider(ui, theme, None);

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let confirm_variant = if opts.destructive {
                        AntButtonVariant::Danger
                    } else {
                        AntButtonVariant::Primary
                    };
                    let confirm_opts = AntButtonOptions {
                        variant: confirm_variant,
                        disabled: opts.confirm_disabled,
                        loading: opts.confirm_loading,
                        ..Default::default()
                    };
                    if ant_button(ui, theme, opts.confirm_label, confirm_opts).clicked() {
                        result = AntModalResult::Confirmed;
                    }

                    ui.add_space(theme.space_xs());

                    if ant_button(
                        ui,
                        theme,
                        opts.cancel_label,
                        AntButtonOptions::default().disabled(opts.confirm_loading),
                    )
                    .clicked()
                    {
                        result = AntModalResult::Cancelled;
                    }
                });
            });
        });

    if result == AntModalResult::Open && !opts.destructive && !opts.confirm_loading {
        let escape_pressed = modal_resp.is_top_modal && ctx.input(|i| i.key_pressed(Key::Escape));
        if modal_resp.backdrop_response.clicked() || escape_pressed {
            result = AntModalResult::Cancelled;
        }
    }

    result
}
