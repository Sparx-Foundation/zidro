// No console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod accesses;
mod adapters;
mod address_list;
mod anim;
mod app;
mod attach;
mod breakpoints;
mod cli;
mod custom_types;
mod disasm;
mod entry_type;
mod hotkeys;
mod i18n;
mod keys;
mod mcp;
mod memory;
mod module_gui;
mod mono_view;
mod notes;
mod overlay;
mod palette;
mod pointers;
mod reached;
mod scanner;
mod scripts;
mod selection;
mod session;
mod speedhack;
mod structure;
mod theme;
mod toast;

rust_i18n::i18n!("locales", fallback = "en");

fn main() -> eframe::Result {
    let language = i18n::Language::from_env();
    i18n::apply(language);

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "run") {
        std::process::exit(cli::run(&args[2..]));
    }
    if args.get(1).is_some_and(|a| a == "mcp") {
        std::process::exit(mcp::bridge::run(&args[2..]));
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(rust_i18n::t!("app.title"))
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([960.0, 600.0])
            // So that the overlay window can be transparent; the main window paints every pixel.
            .with_transparent(true),
        ..Default::default()
    };
    eframe::run_native("zidro", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, language)))))
}
