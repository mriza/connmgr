//! External SSH config modification conflict resolution modal.

use egui::Id;

use crate::components::{
    AntAlertOptions, AntAlertSeverity, AntButtonOptions, AntModalOptions, AntModalResult,
    AntModalSize, ant_alert, ant_button, ant_modal,
};
use crate::state::AppState;
use crate::theme::AntTheme;

/// Renders the external modification conflict modal when `state.pending_conflict` is active.
pub fn render(ctx: &egui::Context, theme: &AntTheme, state: &mut AppState) {
    let Some(conflict_path) = state
        .pending_conflict
        .as_ref()
        .map(|c| c.config_path.display().to_string())
    else {
        return;
    };

    let title = state.t("conflict.title");
    let body = state.t_args("conflict.body", &[("path", &conflict_path)]);
    let overwrite_label = state.t("conflict.overwrite_disk");
    let cancel_label = state.t("conflict.cancel");
    let reload_label = state.t("conflict.reload_from_disk");

    let mut reload_clicked = false;
    let res = ant_modal(
        ctx,
        theme,
        Id::unique("connmgr_conflict_modal"),
        AntModalOptions::new(&title, &overwrite_label, &cancel_label)
            .size(AntModalSize::Medium)
            .destructive(true),
        |ui| {
            ant_alert(
                ui,
                theme,
                AntAlertOptions::new(AntAlertSeverity::Warning, &body),
            );
            ui.add_space(theme.space_md());
            if ant_button(ui, theme, &reload_label, AntButtonOptions::default()).clicked() {
                reload_clicked = true;
            }
        },
    );

    if reload_clicked {
        state.resolve_conflict_reload();
    } else if res == AntModalResult::Confirmed {
        state.resolve_conflict_overwrite();
    } else if res == AntModalResult::Cancelled {
        state.cancel_conflict();
    }
}
