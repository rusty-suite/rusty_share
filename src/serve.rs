//! Serveur sans fenêtre : mode service (`--serve --data <dossier>`, voir
//! `rusty_server::service`). Mêmes réglages, partages, comptes et clés que l'interface, lus
//! dans le dossier de données ; le serveur tourne jusqu'à l'arrêt du service.

use crate::config::Config;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

/// Démarre le partage et le garde en marche ; ne revient qu'en cas d'échec au démarrage.
pub fn run(work_dir: PathBuf) -> Result<(), String> {
    let settings: crate::app::Settings = rusty_core::settings::load(&work_dir);
    let lang = crate::lang::load(&work_dir, &settings.common.language);
    let cfg = Arc::new(RwLock::new(Config::load_checked(&work_dir).0));
    // Pas de fenêtre à réveiller : les demandes d'arrêt de la page d'administration web sont
    // sans effet ici (le service se gère depuis la fenêtre du programme).
    let server = crate::server::Server::start_with(cfg, work_dir.clone(), lang, None)?;
    let urls = server.info.urls.clone();
    log::info!("Partage démarré en service : {}", urls.join(", "));
    rusty_server::service::start_heartbeat(work_dir, urls);
    // Le serveur vit dans ses propres fils : celui-ci attend sans rien consommer.
    let _keep = server;
    loop {
        std::thread::park();
    }
}
