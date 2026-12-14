#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

// =============================================================================
// Rusty Share : point d'entrée
//
// Serveur portable de partage de dossiers et de lecteurs sur le réseau local :
// pages web, WebDAV, droits par compte ou par clé. Avant l'interface : dossier
// de données portable, journal, réglages, mise à jour, instance unique.
// =============================================================================

mod admin_task;
mod app;
mod auth;
mod config;
mod firewall;
mod lang;
mod license_client;
mod licenses;
mod paths;
mod remote;
mod safe_io;
mod serve;
mod server;
mod ui;

use rusty_core::{instance, journal, settings, update};

fn main() -> eframe::Result<()> {
    // Mode service : serveur sans fenêtre, dossier de données imposé par le service.
    let raw: Vec<String> = std::env::args().skip(1).collect();
    // Instance administrateur d'une action ponctuelle (pare-feu, port du PXE) : rien
    // d'autre ne démarre, voir `admin_task`.
    #[cfg(windows)]
    if let Some(code) = admin_task::serve_args(&raw) {
        journal::init(app::APP_ID, app::VERSION, &rusty_core::paths::data_dir(app::APP_ID));
        std::process::exit(code);
    }
    // Service système du démarrage réseau (Linux, voir `server::pxe::host`).
    if let Some(data) = server::pxe::host::serve_args(&raw) {
        journal::init(app::APP_ID, app::VERSION, &data);
        if let Err(e) = server::pxe::host::run(data) {
            log::error!("PXE en service : démarrage impossible : {e}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(data) = rusty_server::service::serve_args(&raw) {
        let work_dir = data.unwrap_or_else(|| rusty_core::paths::data_dir(app::APP_ID));
        let _ = std::fs::create_dir_all(&work_dir);
        journal::init(app::APP_ID, app::VERSION, &work_dir);
        rusty_core::lang::install_local(lang::PACKS, &work_dir, app::VERSION);
        if let Err(e) = serve::run(work_dir) {
            log::error!("Partage en service : démarrage impossible : {e}");
            std::process::exit(1);
        }
        return Ok(());
    }
    let work_dir = rusty_core::paths::data_dir(app::APP_ID);
    journal::init(app::APP_ID, app::VERSION, &work_dir);
    rusty_core::lang::install_local(lang::PACKS, &work_dir, app::VERSION);

    let settings: app::Settings = settings::load(&work_dir);
    let rolled_back = match update::startup(&work_dir, app::VERSION) {
        update::Startup::Relaunched => return Ok(()),
        update::Startup::RolledBack(v) => Some(v),
        update::Startup::Normal => None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Lien « rusty-share:// » (bouton « Monter sur ma machine » de la page web) : assistant
    // de licence dans sa propre fenêtre, sans passer par l'instance unique.
    if let Some(link) = args.iter().find(|a| a.starts_with("rusty-share://")) {
        return license_client::run(link, lang::load(&work_dir, &settings.common.language));
    }
    license_client::register_protocol();
    let args_rx = match instance::start(app::APP_ID, &args) {
        instance::Instance::Secondary => return Ok(()),
        instance::Instance::Primary(rx) => rx,
    };
    update::mark_healthy_later(work_dir.clone());

    let lang = lang::load(&work_dir, &settings.common.language);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            // Linux (Wayland) : identifiant = nom du lanceur du paquet (.desktop), pour que le dock et la barre des tâches affichent le logo du programme.
            .with_app_id("rusty_share")
            .with_inner_size([900.0, 560.0])
            .with_min_inner_size([720.0, 440.0])
            .with_title(app::APP_NAME)
            .with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../assets/img/logo-app-256.png")).unwrap_or_default()),
        // Centrée, 560 pt de haut : la fenêtre reste au-dessus de la barre des tâches
        // sur un écran 1080p à 150 % (le centrage ignore la barre des tâches).
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        app::APP_NAME,
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, lang, work_dir, settings, args_rx, rolled_back)))),
    )
}
