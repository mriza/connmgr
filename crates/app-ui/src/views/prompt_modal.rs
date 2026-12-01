//! Queued interactive SSH prompt modal (`HostKeyConfirm`, `Password`, `Otp`).

use askpass_core::InteractivePromptKind;
use egui::{Id, Key};

use crate::components::{
    AntAlertOptions, AntAlertSeverity, AntControlSize, AntFormItemOptions, AntInputOptions,
    AntModalOptions, AntModalResult, AntModalSize, AntSemanticColor, ant_alert, ant_form_item,
    ant_input, ant_modal, ant_tag,
};
use crate::state::AppState;
use crate::theme::AntTheme;

/// Renders the front-of-queue [`askpass_core::InteractivePromptRequest`] modal if present.
pub fn render(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    let Some((kind, prompt_text, queue_len)) = state.active_prompt().map(|req| {
        (
            req.kind,
            req.prompt_text.clone(),
            state.pending_prompt_count(),
        )
    }) else {
        return;
    };

    let (title, subtitle, confirm_label, cancel_label) = match kind {
        InteractivePromptKind::HostKeyConfirm => (
            state.t("prompts.host_key.title"),
            state.t("prompts.host_key.subtitle"),
            state.t("prompts.host_key.confirm_yes"),
            state.t("prompts.host_key.reject_no"),
        ),
        InteractivePromptKind::Password => (
            state.t("prompts.password_retry.title"),
            state.t_args(
                "prompts.password_retry.subtitle",
                &[("prompt", &prompt_text)],
            ),
            state.t("prompts.generic.submit"),
            state.t("prompts.generic.cancel"),
        ),
        InteractivePromptKind::Otp => (
            state.t("prompts.otp.title"),
            state.t_args("prompts.otp.subtitle", &[("prompt", &prompt_text)]),
            state.t("prompts.generic.submit"),
            state.t("prompts.generic.cancel"),
        ),
    };

    let mut enter_submitted = false;
    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_interactive_prompt_modal"),
        AntModalOptions::new(&title, &confirm_label, &cancel_label)
            .size(AntModalSize::Medium)
            .destructive(false),
        |ui| {
            if queue_len > 1 {
                let badge =
                    state.t_args("prompts.queue_badge", &[("count", &queue_len.to_string())]);
                ant_tag(ui, theme, &badge, AntSemanticColor::Info, false);
                ui.add_space(theme.space_xs());
            }

            ui.label(theme.rich_text(&subtitle));
            ui.add_space(theme.space_sm());

            match kind {
                InteractivePromptKind::HostKeyConfirm => {
                    ant_alert(
                        ui,
                        theme,
                        AntAlertOptions::new(AntAlertSeverity::Warning, &state.t("prompts.title")),
                    );
                    ui.add_space(theme.space_xs());
                    theme.code_block_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(theme.rich_mono(&prompt_text));
                    });
                }
                InteractivePromptKind::Password | InteractivePromptKind::Otp => {
                    let is_password = kind == InteractivePromptKind::Password;
                    let input_label = state.t("prompts.generic.input_label");
                    ant_form_item(
                        ui,
                        theme,
                        AntFormItemOptions::new(&input_label).required(true),
                        |ui| {
                            let resp = ant_input(
                                ui,
                                theme,
                                &mut state.active_prompt_input,
                                AntInputOptions::default()
                                    .password(is_password)
                                    .desired_width(ui.available_width())
                                    .size(AntControlSize::Large),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                enter_submitted = true;
                            }
                        },
                    );
                }
            }
        },
    );

    if enter_submitted || res == AntModalResult::Confirmed {
        state.submit_active_prompt(true);
    } else if res == AntModalResult::Cancelled {
        match kind {
            InteractivePromptKind::HostKeyConfirm => {
                state.submit_active_prompt(false);
            }
            InteractivePromptKind::Password | InteractivePromptKind::Otp => {
                state.cancel_active_prompt();
            }
        }
    }
}
