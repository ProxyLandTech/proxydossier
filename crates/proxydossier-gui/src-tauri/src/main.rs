// No console window behind the app in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Err(e) = proxydossier_gui::run() {
        eprintln!("ProxyDossier could not start: {e}");
        std::process::exit(1);
    }
}
