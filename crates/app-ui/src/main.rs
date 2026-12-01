#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use app_ui::ConnmgrApp;
use app_ui::state::AppPaths;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let paths = match AppPaths::resolve_default() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("connmgr failed to initialize application paths: {err}");
            std::process::exit(1);
        }
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("connmgr — SSH Connection Manager")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "connmgr",
        options,
        Box::new(|cc| Ok(Box::new(ConnmgrApp::new(cc, paths)))),
    )
}
