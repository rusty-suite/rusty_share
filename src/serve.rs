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
    // Les demandes d'arrêt ou de redémarrage de la page d'administration web réveillent ce fil.
    let main = std::thread::current();
    let wake: crate::server::Wake = Arc::new(move || main.unpark());
    let mut server = crate::server::Server::start_with(cfg, work_dir.clone(), lang.clone(), Some(wake.clone()))?;
    let urls = server.info.urls.clone();
    log::info!("Partage démarré en service : {}", urls.join(", "));
    // Mises à jour sans fenêtre pour les proposer : installées seules, puis le système
    // relance le service sur la nouvelle version (réglage « Rechercher les mises à jour »).
    rusty_core::update::mark_healthy_later(work_dir.clone());
    let settings_dir = work_dir.clone();
    rusty_core::update::spawn_service_updates(work_dir.clone(), crate::app::APP_ID, crate::app::APP_ID, crate::app::VERSION, crate::app::user_agent(), move || {
        rusty_core::settings::load::<crate::app::Settings>(&settings_dir).common.check_updates
    });
    rusty_server::service::start_heartbeat(work_dir.clone(), urls);
    // Le serveur vit dans ses propres fils : celui-ci attend une demande de la page web.
    loop {
        std::thread::park();
        match server.take_request() {
            Some(crate::server::ControlRequest::Stop) => {
                // Sortie normale (code 0) : ni le Planificateur de tâches ni systemd ne
                // relancent le service ; il repart avec l'ordinateur ou depuis la fenêtre.
                server.stop();
                rusty_server::service::clear_status(&work_dir);
                log::info!("Service arrêté depuis la page d'administration web");
                std::process::exit(0);
            }
            Some(crate::server::ControlRequest::Restart) => {
                server.stop();
                let cfg = Arc::new(RwLock::new(Config::load_checked(&work_dir).0));
                server = crate::server::Server::start_with(cfg, work_dir.clone(), lang.clone(), Some(wake.clone()))?;
                log::info!("Service redémarré depuis la page d'administration web");
            }
            None => {}
        }
    }
}
