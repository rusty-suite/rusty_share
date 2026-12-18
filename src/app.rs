//! État de Rusty Share et châssis de la charte. L'application est la console
//! d'administration locale : partages, accès, serveur.

use crate::config::{Config, Share};
use crate::lang::{self, Lang};
use crate::server::Server;
use rusty_core::settings::CommonSettings;
use rusty_core::update::{self, Release, UpdateStatus};
use rusty_ui::rusty_logo::{Logo, LogoAnim};
use rusty_ui::{self as ui_kit, Tone};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, RwLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_ID: &str = "rusty_share";
pub const APP_NAME: &str = "Rusty Share";
pub const LICENSE: &str = env!("CARGO_PKG_LICENSE");
pub const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
pub const AUTHORS: &str = env!("CARGO_PKG_AUTHORS");

pub fn user_agent() -> String {
    format!("{APP_ID}/{VERSION}")
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub common: CommonSettings,
    /// Démarrer le serveur à l'ouverture du programme.
    #[serde(default)]
    pub autostart: bool,
    /// « Démarrer avec l'ordinateur » déjà proposé (activé par défaut une seule fois).
    #[serde(default)]
    pub startup_offered: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Shares,
    /// Bibliothèque ISO (et, plus tard, démarrage réseau PXE), séparée des partages.
    Iso,
    Access,
    Licenses,
    Server,
}

pub const SECTIONS: [(Section, &str, &str); 5] = [
    (Section::Shares, "nav.shares", ui_kit::icons::FOLDER),
    (Section::Iso, "nav.iso", ui_kit::icons::phosphor::DISC),
    (Section::Access, "nav.access", ui_kit::icons::VPN),
    (Section::Licenses, "nav.licenses", ui_kit::icons::phosphor::KEY),
    (Section::Server, "nav.server", ui_kit::icons::SERVER),
];

/// Formulaires de saisie.
#[derive(Default)]
pub struct Forms {
    pub share_name: String,
    pub share_path: String,
    pub user: String,
    pub password: String,
    pub admin: bool,
    pub key_label: String,
    /// Compte dont le mot de passe est en cours de changement, et la saisie.
    pub password_for: Option<String>,
    pub new_password: String,
    /// Lecteurs détectés cochés pour un partage groupé.
    pub drives_checked: std::collections::BTreeSet<PathBuf>,
    pub port: String,
    /// Limites de la vue web (saisies texte : upload Mo, zip Mo, zip éléments, jours de corbeille).
    pub web: [String; 4],
    /// Nom d'une nouvelle licence partagée.
    pub license_name: String,
}

/// Opération longue sur le serveur : état « en cours » visible jusqu'à sa fin.
enum Busy {
    Starting(Receiver<Result<Server, String>>),
    /// `restart` : relancer le serveur une fois arrêté (demande de la page d'administration web).
    Stopping(Receiver<()>, bool),
}

pub struct App {
    ctx: egui::Context,
    /// Redirection de port UPnP en cours (accès depuis l'extérieur).
    pub remote: Option<crate::remote::Mapping>,
    /// Fenêtre d'avertissement de risque avant d'activer l'accès extérieur.
    pub show_remote_warning: bool,
    pub remote_ack: bool,
    pub lang: Lang,
    pub work_dir: PathBuf,
    pub settings: Settings,
    pub config: Arc<RwLock<Config>>,
    pub server: Option<Server>,
    /// Démarrage réseau (PXE), séparé du serveur de partage.
    pub pxe: Option<crate::server::pxe::Pxe>,
    /// Ports du PXE tenus par d'autres programmes (onglet PXE, voir `ui::pxe_ports`).
    pub pxe_ports: crate::ui::pxe_ports::PortsUi,
    /// Préparation du PXE en cours (droits d'administration) et son résultat.
    pub pxe_task: Option<(PxeTask, Receiver<Result<bool, String>>)>,
    pub server_error: Option<String>,
    pub logo: Logo,
    pub toasts: ui_kit::Toasts,
    pub zones: ui_kit::Zones,
    pub show_language: bool,
    pub show_about: bool,
    /// Touche F1 : fenêtre d'aide (appui court) ou raccourcis au survol (appui long).
    pub key_help: ui_kit::KeyHelp,
    /// Signature de l'exécutable (sceau dans À propos), lue en arrière-plan.
    pub signature: ui_kit::SignatureBadge,
    signature_rx: Option<Receiver<ui_kit::SignatureBadge>>,
    pub show_settings: bool,
    pub show_update: bool,
    pub online: Option<bool>,
    net_rx: Option<Receiver<bool>>,
    lang_rx: Option<Receiver<Result<usize, String>>>,
    pub update: Option<Release>,
    update_rx: Option<Receiver<UpdateStatus>>,
    /// Vérification manuelle (bouton « Vérifier maintenant ») en cours / dernier résultat.
    pub check_now_rx: Option<Receiver<UpdateStatus>>,
    pub update_note: Option<(Tone, String)>,
    /// Démarrage ou arrêt du serveur en cours (fil séparé : la fenêtre reste réactive).
    busy: Option<Busy>,
    pub install_rx: Option<Receiver<Result<(), String>>>,
    args_rx: Receiver<Vec<String>>,
    pub section: Section,
    pub forms: Forms,
    pub firewall: crate::ui::firewall::State,
    /// Mode service du serveur (état lu en arrière-plan, actions sans bloquer la fenêtre).
    pub service: Option<rusty_server::service::Controller>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        lang: Lang,
        work_dir: PathBuf,
        settings: Settings,
        args_rx: Receiver<Vec<String>>,
        rolled_back: Option<String>,
    ) -> Self {
        let mut app = Self::build(cc.egui_ctx.clone(), lang, work_dir, settings, args_rx, rolled_back, true);
        // Partage démarré à l'ouverture, sauf s'il tourne déjà en service (même port).
        if app.settings.autostart && !app.service_running() {
            app.start_server(0.0);
        }
        if app.cfg().iso.pxe.auto_start {
            app.start_pxe();
        }
        app
    }

    /// Application sans fenêtre pour les tests d'interface simulés : rien n'est lancé en
    /// arrière-plan (réseau, signature, serveur).
    #[cfg(test)]
    pub fn for_tests(work_dir: PathBuf, lang: Lang) -> Self {
        let (_tx, rx) = mpsc::channel();
        Self::build(egui::Context::default(), lang, work_dir, Settings::default(), rx, None, false)
    }

    /// Contexte egui de l'application (tests d'interface simulés).
    #[cfg(test)]
    pub fn ctx_for_tests(&self) -> egui::Context {
        self.ctx.clone()
    }

    /// État initial commun : `background` lance les vérifications en arrière-plan
    /// (connexion Internet, signature de l'exécutable).
    fn build(ctx: egui::Context, lang: Lang, work_dir: PathBuf, settings: Settings, args_rx: Receiver<Vec<String>>, rolled_back: Option<String>, background: bool) -> Self {
        ui_kit::install(&ctx);
        let tr = lang.clone();
        ui_kit::set_texts(&ctx, ui_kit::KitTexts::from_lookup(|k| tr.t(k)));
        let mut logo = Logo::new(LogoAnim::Scan);
        logo.play_launch(0.0);
        let (config, config_backup) = Config::load_checked(&work_dir);
        let port = config.server.port.to_string();
        let web = [config.web.max_upload_mb, config.web.zip_max_mb, config.web.zip_max_entries, config.web.trash_days].map(|v| v.to_string());
        let mut app = Self {
            ctx,
            remote: None,
            show_remote_warning: false,
            remote_ack: false,
            lang,
            work_dir,
            settings,
            config: Arc::new(RwLock::new(config)),
            server: None,
            pxe: None,
            pxe_ports: Default::default(),
            pxe_task: None,
            server_error: None,
            logo,
            toasts: ui_kit::Toasts::default(),
            zones: ui_kit::Zones::default(),
            show_language: false,
            show_about: false,
            key_help: ui_kit::KeyHelp::default(),
            signature: ui_kit::SignatureBadge::Checking,
            signature_rx: background.then(spawn_signature_check),
            show_settings: false,
            show_update: false,
            online: None,
            net_rx: background.then(|| rusty_core::net::check_in_background(user_agent())),
            lang_rx: None,
            update: None,
            update_rx: None,
            check_now_rx: None,
            update_note: None,
            busy: None,
            install_rx: None,
            args_rx,
            section: Section::Shares,
            forms: Forms { port, web, ..Forms::default() },
            firewall: Default::default(),
            service: None,
        };
        // share.toml illisible : copie `.bak-<date>` conservée, l'utilisateur est prévenu.
        if let Some(b) = config_backup {
            let name = b.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let text = app.lang.t("app.data_unreadable").replace("{files}", &name);
            app.toasts.push(Tone::Warning, app.lang.t("app.data_unreadable_title"), text);
        }
        if let Some(v) = rolled_back {
            let text = app.lang.tf("kit.update_restored_text", &[("version", &v)]);
            app.toasts.push(Tone::Warning, app.lang.t("kit.update_restored"), text);
        }
        app
    }

    /// Lance le PXE et tout ce qu'il lui faut, en un clic :
    /// - Linux : service système (installé une fois, avec les ports du pare-feu, voir
    ///   `server::pxe::host`), puis demande de démarrage ;
    /// - ailleurs : PXE dans ce programme, et règles du pare-feu Windows créées si elles
    ///   manquent (fenêtre UAC une seule fois).
    pub fn start_pxe(&mut self) {
        if self.pxe_active() {
            return;
        }
        let cfg = self.cfg();
        let port = cfg.iso.pxe.http_port;
        let address = match crate::server::pxe::pick_address(&cfg) {
            Ok(a) => a,
            Err(key) => {
                self.toasts.push(Tone::Error, self.lang.t("pxe.error"), self.lang.t(key));
                return;
            }
        };
        if PXE_HOST {
            use crate::server::pxe::host;
            if host::ready(&self.work_dir, port) {
                if let Err(e) = host::want(&self.work_dir, true) {
                    self.toasts.push(Tone::Error, self.lang.t("pxe.error"), e.to_string());
                }
            } else {
                self.toasts.push(Tone::Info, self.lang.t("pxe.preparing"), self.lang.t("pxe.preparing_text"));
                let dir = self.work_dir.clone();
                self.spawn_pxe_task(PxeTask::Prepare, move || host::install(&dir, port).and_then(|()| host::want(&dir, true).map_err(|e| e.to_string())).map(|()| true));
            }
            return;
        }
        match crate::server::pxe::Pxe::start(self.config.clone(), address, port) {
            Ok(p) => {
                self.toasts.push(Tone::Success, self.lang.t("pxe.started"), p.status.menu.clone());
                self.pxe = Some(p);
                if crate::firewall::SUPPORTED {
                    if let Ok(exe) = std::env::current_exe() {
                        self.spawn_pxe_task(PxeTask::Firewall, move || crate::firewall::ensure_pxe(&exe, port));
                    }
                }
            }
            Err(e) => {
                self.toasts.push(Tone::Error, self.lang.t("pxe.error"), e);
            }
        }
    }

    pub fn stop_pxe(&mut self) {
        if let Some(p) = self.pxe.take() {
            p.stop();
        }
        if PXE_HOST {
            if let Err(e) = crate::server::pxe::host::want(&self.work_dir, false) {
                self.toasts.push(Tone::Error, self.lang.t("pxe.error"), e.to_string());
            }
        }
    }

    /// Retire le service système du PXE (Linux) et referme les ports du pare-feu.
    pub fn remove_pxe_host(&mut self) {
        let (dir, port) = (self.work_dir.clone(), self.cfg().iso.pxe.http_port);
        self.spawn_pxe_task(PxeTask::Remove, move || crate::server::pxe::host::uninstall(&dir, port).map(|()| true));
    }

    fn spawn_pxe_task(&mut self, task: PxeTask, job: impl FnOnce() -> Result<bool, String> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
        self.pxe_task = Some((task, rx));
    }

    /// Résultat d'une préparation du PXE (appelé à chaque image).
    fn poll_pxe_task(&mut self, ctx: &egui::Context) {
        let Some((task, rx)) = &self.pxe_task else { return };
        let task = *task;
        let r = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(300));
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => Err("interrompu".into()),
        };
        self.pxe_task = None;
        let (tone, key) = match (task, &r) {
            (PxeTask::Prepare, Ok(_)) => (Tone::Success, "pxe.started"),
            (PxeTask::Prepare, Err(_)) => (Tone::Error, "pxe.prepare_failed"),
            (PxeTask::Firewall, Ok(true)) => (Tone::Success, "pxe.firewall_opened"),
            (PxeTask::Firewall, Ok(false)) => return,
            (PxeTask::Firewall, Err(_)) => (Tone::Warning, "pxe.firewall_failed"),
            (PxeTask::Remove, Ok(_)) => (Tone::Success, "pxe.host_removed"),
            (PxeTask::Remove, Err(_)) => (Tone::Error, "pxe.host_remove_failed"),
        };
        self.toasts.push(tone, self.lang.t(key), r.err().unwrap_or_default());
    }

    /// Le PXE est lancé (ou demandé au service système).
    pub fn pxe_active(&self) -> bool {
        self.pxe.is_some() || (PXE_HOST && crate::server::pxe::host::wanted(&self.work_dir))
    }

    /// État du PXE à afficher.
    pub fn pxe_view(&self) -> PxeView {
        if let Some(p) = &self.pxe {
            return PxeView::Running(p.status.clone());
        }
        if matches!(self.pxe_task, Some((PxeTask::Prepare, _))) {
            return PxeView::Preparing;
        }
        if !PXE_HOST || !crate::server::pxe::host::wanted(&self.work_dir) {
            return PxeView::Stopped;
        }
        match crate::server::pxe::host::status(&self.work_dir) {
            Some(s) => match (s.running, s.error_key, s.error) {
                (Some(st), _, _) => PxeView::Running(st),
                (None, Some(k), _) => PxeView::Failed(self.lang.t(&k)),
                (None, None, Some(e)) => PxeView::Failed(e),
                (None, None, None) => PxeView::Starting,
            },
            None => PxeView::Waiting,
        }
    }

    /// Copie de la configuration (lecture).
    pub fn cfg(&self) -> Config {
        self.config.read().map(|c| c.clone()).unwrap_or_default()
    }

    /// Modifie la configuration et l'enregistre ; le serveur en cours l'applique aussitôt.
    pub fn edit(&mut self, f: impl FnOnce(&mut Config)) {
        let result = match self.config.write() {
            Ok(mut cfg) => {
                f(&mut cfg);
                cfg.save(&self.work_dir)
            }
            Err(e) => Err(std::io::Error::other(e.to_string())),
        };
        if let Err(e) = result {
            let title = self.lang.t("error.save");
            self.toasts.push(Tone::Error, title, e.to_string());
        }
    }

    pub fn add_share(&mut self, name: String, path: PathBuf) {
        self.edit(|c| c.shares.push(Share::folder(name, path)));
    }

    /// Ajoute plusieurs dossiers ou lecteurs, chacun avec un nom libre proposé.
    pub fn add_folders(&mut self, dirs: Vec<PathBuf>) {
        self.edit(|c| {
            for d in dirs {
                if c.shares.iter().any(|s| s.path == d) {
                    continue;
                }
                let name = c.unique_share_name(&crate::ui::shares::suggest_name(&d));
                c.shares.push(Share::folder(name, d));
            }
        });
    }

    /// Partage de fichiers : les fichiers choisis forment un seul partage.
    pub fn add_files(&mut self, files: Vec<PathBuf>) {
        if files.is_empty() {
            return;
        }
        self.edit(|c| {
            let base = files[0].file_stem().map(|s| crate::ui::shares::suggest_name(std::path::Path::new(&s))).unwrap_or_default();
            let name = c.unique_share_name(if base.is_empty() { "fichiers" } else { &base });
            c.shares.push(Share::collection(name, files));
        });
    }

    /// Le partage tourne-t-il en service (fichier d'état récent) ? La fenêtre ne lance alors
    /// pas un second serveur sur le même port.
    /// Adresse du serveur en marche (fenêtre ou service), pour les liens de connexion.
    pub fn base_url(&self) -> Option<String> {
        if let Some(s) = &self.server {
            return s.info.urls.first().cloned();
        }
        match self.service.as_ref().and_then(|c| c.state()) {
            Some(rusty_server::service::State::Running(st)) => st.urls.first().cloned(),
            _ => None,
        }
    }

    pub fn service_running(&self) -> bool {
        rusty_server::service::Service::current(APP_ID, APP_NAME, &self.work_dir).is_some_and(|s| matches!(s.state(), rusty_server::service::State::Running(_)))
    }

    pub fn start_server(&mut self, now: f64) {
        if self.server.is_some() || self.busy.is_some() {
            return;
        }
        if self.service_running() {
            self.toasts.push(Tone::Info, self.lang.t("service.title"), self.lang.t("service.gui_disabled"));
            return;
        }
        // La page d'administration web peut demander un arrêt ou un redémarrage : on réveille la fenêtre.
        let ctx = self.ctx.clone();
        let wake: crate::server::Wake = Arc::new(move || ctx.request_repaint());
        let (cfg, dir, lang) = (self.config.clone(), self.work_dir.clone(), self.lang.clone());
        let (tx, rx) = mpsc::channel();
        // Le démarrage peut durer plusieurs secondes (certificat, port, annonce) : fil séparé.
        std::thread::spawn(move || {
            let _ = tx.send(Server::start_with(cfg, dir, lang, Some(wake)));
        });
        self.logo.start(now);
        self.busy = Some(Busy::Starting(rx));
    }

    /// Arrêt en fil séparé (retrait de la redirection du routeur et fin des connexions : quelques secondes).
    pub fn stop_server_async(&mut self, now: f64, restart: bool) {
        if self.busy.is_some() {
            return;
        }
        let (remote, server) = (self.remote.take(), self.server.take());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            if let Some(m) = remote {
                m.stop();
            }
            if let Some(s) = server {
                s.stop();
            }
            let _ = tx.send(());
        });
        self.logo.start(now);
        self.busy = Some(Busy::Stopping(rx, restart));
    }

    /// Fin d'un démarrage ou d'un arrêt : le logo prend son statut final (visible 1 s).
    fn poll_busy(&mut self, now: f64) {
        enum Done {
            Started(Result<Server, String>),
            Stopped(bool),
        }
        let done = match &self.busy {
            Some(Busy::Starting(rx)) => rx.try_recv().ok().map(Done::Started),
            Some(Busy::Stopping(rx, restart)) => rx.try_recv().ok().map(|_| Done::Stopped(*restart)),
            None => None,
        };
        let Some(done) = done else { return };
        self.busy = None;
        match done {
            Done::Started(Ok(s)) => {
                self.server = Some(s);
                self.server_error = None;
                self.logo.finish(true, now);
            }
            Done::Started(Err(e)) => {
                self.server_error = Some(e);
                self.logo.finish(false, now);
            }
            Done::Stopped(restart) => {
                self.logo.finish(true, now);
                if restart {
                    self.start_server(now);
                }
            }
        }
    }

    /// Bouton du haut : arrête ce qui tourne (service ou serveur de la fenêtre), sinon
    /// démarre le service s'il est installé, ou le serveur de la fenêtre.
    fn toggle_server(&mut self, now: f64, service_running: bool, service_installed: bool) {
        use rusty_server::service::Action;
        if service_running {
            if let Some(c) = self.service.as_mut() {
                c.run(Action::Stop);
            }
        } else if self.server.is_some() {
            self.stop_server_async(now, false);
        } else if service_installed {
            if let Some(c) = self.service.as_mut() {
                c.run(Action::Start);
            }
        } else {
            self.start_server(now);
        }
    }

    pub fn stop_server(&mut self) {
        // La redirection du routeur est retirée avant l'arrêt : aucune trace après la fermeture.
        if let Some(m) = self.remote.take() {
            m.stop();
        }
        if let Some(s) = self.server.take() {
            s.stop();
        }
    }

    /// Mode service, à chaque image : état relu en arrière-plan, fin des actions annoncée,
    /// et « Démarrer avec l'ordinateur » activé par défaut au premier lancement (voir
    /// `rusty_server::service::Controller::offer_default`).
    fn service_tick(&mut self, ctx: &egui::Context) {
        use rusty_server::service::{Action, Controller, Service};
        if self.service.is_none() {
            self.service = Service::current(APP_ID, APP_NAME, &self.work_dir).map(Controller::new);
        }
        let Some(ctrl) = self.service.as_mut() else { return };
        if let Some((action, result)) = ctrl.tick() {
            let key = match action {
                Action::Install => "service.installed",
                Action::Restart => "service.restarted",
                Action::Uninstall => "service.removed",
                Action::Stop => "service.stopped_done",
                Action::Start => "service.started",
            };
            match result {
                Ok(()) => self.toasts.push(Tone::Success, self.lang.t(key), String::new()),
                Err(e) => self.toasts.push(Tone::Error, self.lang.t("service.failed"), e),
            };
        }
        let mut offered = self.settings.startup_offered;
        let installing = ctrl.offer_default(&mut offered);
        if offered != self.settings.startup_offered {
            self.settings.startup_offered = offered;
            self.save_settings();
        }
        if installing {
            // Le service prend le port : le serveur de la fenêtre s'arrête d'abord.
            self.stop_server();
            self.toasts.push(Tone::Info, self.lang.t("service.startup_asked"), self.lang.t("service.startup_asked_text"));
        }
        ctx.request_repaint_after(std::time::Duration::from_secs(2));
    }

    /// Réglage « Démarrer avec l'ordinateur » : installe ou retire le service.
    pub fn set_start_with_computer(&mut self, on: bool) {
        use rusty_server::service::Action;
        if on {
            self.stop_server();
        }
        if let Some(c) = self.service.as_mut() {
            c.run(if on { Action::Install } else { Action::Uninstall });
        }
    }

    pub fn save_settings(&self) {
        if let Err(e) = rusty_core::settings::save(&self.work_dir, &self.settings) {
            log::warn!("Réglages non enregistrés : {e}");
        }
    }

    pub fn reload_language(&mut self, ctx: &egui::Context) {
        self.lang = lang::load(&self.work_dir, &self.settings.common.language);
        let tr = self.lang.clone();
        ui_kit::set_texts(ctx, ui_kit::KitTexts::from_lookup(|k| tr.t(k)));
    }

    fn poll_kit(&mut self, ctx: &egui::Context) {
        if let Some(sig) = self.signature_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.signature = sig;
            self.signature_rx = None;
        }
        if let Some(online) = self.net_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.net_rx = None;
            self.online = Some(online);
            if online {
                let (dir, ua) = (self.work_dir.clone(), user_agent());
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    let _ = tx.send(rusty_core::lang::refresh_remote(APP_ID, lang::PACKS, &dir, &ua));
                });
                self.lang_rx = Some(rx);
                if self.settings.common.check_updates {
                    let (tx, rx) = mpsc::channel();
                    let dir = self.work_dir.clone();
                    std::thread::spawn(move || {
                        // Au plus une vérification par 24 h, sans l'API GitHub (voir rusty_core::update).
                        let _ = tx.send(update::check_throttled(&dir, APP_ID, APP_ID, VERSION, &user_agent()));
                    });
                    self.update_rx = Some(rx);
                }
            }
        }
        if let Some(Ok(n)) = self.lang_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.lang_rx = None;
            if n > 0 {
                self.reload_language(ctx);
            }
        }
        if let Some(status) = self.update_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.update_rx = None;
            match status {
                // Trouvée au démarrage : la fenêtre de mise à jour s'ouvre (le badge seul
                // passait inaperçu).
                UpdateStatus::Available(r) => {
                    self.update = Some(r);
                    self.show_update = true;
                }
                UpdateStatus::RateLimited => {
                    self.toasts.push(Tone::Warning, self.lang.t("kit.update_rate_limited"), String::new());
                }
                UpdateStatus::UpToDate => {}
                UpdateStatus::Failed(e) => log::warn!("Vérification des mises à jour impossible : {e}"),
            }
        }
        if let Some(status) = self.check_now_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.check_now_rx = None;
            self.update_note = Some(match status {
                UpdateStatus::Available(r) => {
                    self.update = Some(r);
                    self.show_update = true;
                    (Tone::Info, self.lang.t("kit.update_available"))
                }
                UpdateStatus::RateLimited => (Tone::Warning, self.lang.t("kit.update_rate_limited")),
                UpdateStatus::UpToDate => (Tone::Success, self.lang.t("kit.update_up_to_date")),
                UpdateStatus::Failed(e) => (Tone::Error, e),
            });
        }
        if let Some(result) = self.install_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.install_rx = None;
            match result {
                Ok(()) => {
                    self.stop_server();
                    if let Ok(exe) = std::env::current_exe() {
                        let _ = std::process::Command::new(exe).spawn();
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(e) => {
                    self.show_update = false;
                    self.toasts.push(Tone::Error, self.lang.t("kit.update_failed"), e);
                }
            }
        }
        if self.args_rx.try_iter().count() > 0 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }

    /// Démarre ou arrête la redirection de port selon le réglage et l'état du serveur.
    fn sync_remote(&mut self) {
        let (enabled, lookup) = self.config.read().map(|c| (c.remote.enabled, c.remote.public_ip_lookup)).unwrap_or((false, false));
        let target = self.server.as_ref().and_then(|s| s.info.lan_ip.map(|ip| std::net::SocketAddr::new(ip.into(), s.info.port)));
        match (enabled.then_some(target).flatten(), self.remote.is_some()) {
            (Some(local), false) => self.remote = Some(crate::remote::Mapping::start(local, lookup, user_agent())),
            (None, true) => {
                if let Some(m) = self.remote.take() {
                    m.stop();
                }
            }
            _ => {}
        }
    }

    /// Exécute l'arrêt ou le redémarrage demandé depuis la page d'administration web.
    fn poll_web_requests(&mut self, now: f64) {
        use crate::server::ControlRequest;
        if self.busy.is_some() {
            return;
        }
        let Some(req) = self.server.as_ref().and_then(|s| s.take_request()) else { return };
        let restart = req == ControlRequest::Restart;
        self.stop_server_async(now, restart);
        let key = if restart { "server.restarted_web" } else { "server.stopped_web" };
        self.toasts.push(Tone::Info, self.lang.t(key), String::new());
    }

    fn start_install(&mut self) {
        let Some(release) = self.update.clone() else { return };
        let (dir, ua) = (self.work_dir.clone(), user_agent());
        let (checksum_text, unsigned_text) = (self.lang.t("kit.update_checksum"), self.lang.t("kit.update_unsigned"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // Une mise à jour sans signature valide de la suite est refusée par le kit.
            let r = update::install(&release, VERSION, &dir, &ua).map_err(|e| match e {
                update::UpdateError::Checksum => checksum_text,
                update::UpdateError::Unsigned => unsigned_text,
                other => other.to_string(),
            });
            let _ = tx.send(r);
        });
        self.install_rx = Some(rx);
    }

    /// « Exporter le journal » (À propos) : dossier personnel et nom du compte masqués.
    fn export_log(&mut self) {
        let Some(dest) = rfd::FileDialog::new().set_file_name(format!("{APP_ID}-journal.log")).add_filter("Log", &["log", "txt"]).save_file() else {
            return;
        };
        let log = self.work_dir.join(format!("{APP_ID}.log"));
        match rusty_core::journal::export(&log, &dest) {
            Ok(()) => {
                self.toasts.push(Tone::Success, self.lang.t("kit.log_exported"), dest.display().to_string());
            }
            Err(e) => {
                self.toasts.push(Tone::Error, self.lang.t("kit.log_exported"), e.to_string());
            }
        }
    }

    fn app_info(&self) -> ui_kit::AppInfo {
        ui_kit::AppInfo { name: APP_NAME.into(), description: self.lang.t("app.description"), version: VERSION.into() }
    }

    fn kit_windows(&mut self, ctx: &egui::Context) {
        let lang = self.lang.clone();
        let tr = |k: &str| lang.t(k);
        let langs: Vec<(String, String)> = rusty_core::lang::STEMS
            .iter()
            .map(|s| (s.to_string(), rusty_core::lang::language_name(lang::PACKS, s)))
            .collect();
        let folder = self.work_dir.join("lang").display().to_string();
        if let Some(stem) = ui_kit::language_window(ctx, &mut self.show_language, &tr, &lang.stem, &langs, &folder) {
            self.settings.common.language = stem;
            self.save_settings();
            self.reload_language(ctx);
        }
        crate::ui::remote::warning_dialog(self, ctx);
        let info = self.app_info();
        let signature = self.signature.clone();
        if ui_kit::about_window_with(ctx, &mut self.show_about, &tr, &info, LICENSE, REPOSITORY, AUTHORS, Some(&signature)) == ui_kit::AboutAction::ExportLog {
            self.export_log();
        }
        // F1 : aide clavier (rusty_share n'a pas de raccourci propre : ceux de la suite).
        ui_kit::help_window(ctx, &mut self.key_help, &tr, &[]);
        // Fenêtre Paramètres (rouage) : réglage « Rechercher les mises à jour », enregistré
        // avec les autres paramètres et lu au démarrage (voir `check_updates`).
    // Démarrer avec l'ordinateur : (installé ?, action en cours).
    let startup = app_service_state(self);
    let mut startup_set: Option<bool> = None;
        let mut show_settings = self.show_settings;
        let mut check_clicked = false;
        let checking = self.check_now_rx.is_some();
        let note = self.update_note.clone();
        if !show_settings {
            // Fermée : la prochaine ouverture relit l'état du pare-feu.
            self.firewall.reset();
        }
        let firewall = &mut self.firewall;
        let mut check_updates = self.settings.common.check_updates;
        ui_kit::dialog(
            ctx,
            "settings",
            ui_kit::icons::GEAR,
            &lang.t("kit.settings"),
            &mut show_settings,
            |ui| {
                // Démarrer avec l'ordinateur : le serveur tourne en service (Windows : tâche au
                // démarrage ; Linux : systemd), même sans session ouverte.
                let installed = startup.0;
                let mut on = installed.unwrap_or(false);
                let text = lang.t(if on { "settings.on" } else { "settings.off" });
                ui_kit::setting_row(ui, &lang.t("service.start_with_pc"), Some(&lang.t("service.start_with_pc_help")), |ui| {
                    ui.add_enabled_ui(installed.is_some() && !startup.1, |ui| {
                        if ui_kit::slider2(ui, &mut on, &text).changed() {
                            startup_set = Some(on);
                        }
                    });
                    if startup.1 {
                        ui.spinner();
                    }
                });
                ui_kit::update_toggle_row(
                    ui,
                    &mut check_updates,
                    &lang.t("kit.check_updates"),
                    &lang.t("kit.check_updates_help"),
                    &lang.t("kit.update_on"),
                    &lang.t("kit.update_off"),
                );
                ui.horizontal(|ui| {
                    if ui_kit::button_enabled(ui, !checking, &lang.t("kit.update_check_now"), ui_kit::ButtonKind::Secondary).clicked() {
                        check_clicked = true;
                    }
                    if checking {
                        ui.spinner();
                    }
                });
                if let Some((tone, text)) = &note {
                    ui_kit::banner(ui, *tone, text, None);
                }
                crate::ui::firewall::show(firewall, ui, &lang);
            },
            |_| {},
        );
        self.show_settings = show_settings;
        if let Some(on) = startup_set {
            self.set_start_with_computer(on);
        }
        if check_clicked {
            self.update_note = None;
            let (dir, tx_rx) = (self.work_dir.clone(), mpsc::channel());
            let (tx, rx) = tx_rx;
            std::thread::spawn(move || {
                let _ = tx.send(update::check_now(&dir, APP_ID, APP_ID, VERSION, &user_agent()));
            });
            self.check_now_rx = Some(rx);
        }
        if checking {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        if check_updates != self.settings.common.check_updates {
            self.settings.common.check_updates = check_updates;
            self.save_settings();
        }
        if let Some(v) = self.update.as_ref().map(|r| r.version.clone()) {
            let installing = self.install_rx.is_some();
            if ui_kit::update_window(ctx, &mut self.show_update, &tr, &v, installing) == ui_kit::UpdateChoice::Install && !installing {
                self.start_install();
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.service_tick(ctx);
        let now = ctx.input(|i| i.time);
        self.zones.begin_frame(ctx);
        self.key_help.begin_frame(ctx);
        self.poll_kit(ctx);
        self.poll_web_requests(now);
        self.poll_busy(now);
        self.sync_remote();

        let languages = self.lang.tf("kit.languages_count", &[("count", &rusty_core::lang::STEMS.len().to_string())]);
        let update_version = self.update.as_ref().map(|r| r.version.clone());
        let mut action = ui_kit::status_bar(
            ctx,
            &ui_kit::StatusInfo { online: self.online, languages: &languages, update: update_version.as_deref(), version: VERSION },
        );
        let info = self.app_info();
        let labels: Vec<String> = SECTIONS.iter().map(|(_, key, _)| self.lang.t(key)).collect();
        let items: Vec<ui_kit::SidebarItem> =
            SECTIONS.iter().zip(&labels).map(|((_, _, icon), label)| ui_kit::SidebarItem { icon, label }).collect();
        let mut selected = SECTIONS.iter().position(|(s, _, _)| *s == self.section).unwrap_or(0);
        let collapsed_before = self.settings.common.sidebar_collapsed;
        let a = ui_kit::sidebar(ctx, &mut self.logo, &info, &items, &mut selected, &mut self.settings.common.sidebar_collapsed);
        if a != ui_kit::ChromeAction::None {
            action = a;
        }
        self.section = SECTIONS[selected.min(SECTIONS.len() - 1)].0;
        if self.settings.common.sidebar_collapsed != collapsed_before {
            self.save_settings();
        }
        let title = labels[selected.min(labels.len() - 1)].clone();
        // Le serveur tourne soit dans cette fenêtre, soit en service (« Démarrer avec
        // l'ordinateur ») : le bouton du haut arrête et démarre l'un ou l'autre.
        let service_state = self.service.as_ref().and_then(|c| c.state()).cloned();
        let service_running = matches!(service_state, Some(rusty_server::service::State::Running(_)));
        let service_installed = matches!(service_state, Some(rusty_server::service::State::Running(_) | rusty_server::service::State::Stopped));
        let service_busy = self.service.as_ref().is_some_and(|c| c.busy());
        let running = self.server.is_some() || service_running;
        let busy = self.busy.is_some() || service_busy;
        let (label, kind) = if service_busy {
            (self.lang.t("service.working"), ui_kit::ButtonKind::Secondary)
        } else if matches!(self.busy, Some(Busy::Starting(_))) {
            (self.lang.t("server.starting"), ui_kit::ButtonKind::Secondary)
        } else if matches!(self.busy, Some(Busy::Stopping(..))) {
            (self.lang.t("server.stopping"), ui_kit::ButtonKind::Secondary)
        } else if running {
            (self.lang.t("server.stop"), ui_kit::ButtonKind::Secondary)
        } else {
            (self.lang.t("server.start"), ui_kit::ButtonKind::Primary)
        };
        let mut toggle = false;
        let a = ui_kit::toolbar(ctx, &title, |ui| {
            if ui_kit::button_enabled(ui, !busy, &label, kind).clicked() {
                toggle = true;
            }
            if busy {
                ui.spinner();
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
            }
            let (color, text) = if service_running {
                (ui_kit::tokens::SUCCESS, self.lang.t("service.running_short"))
            } else if running {
                (ui_kit::tokens::SUCCESS, self.lang.t("server.running"))
            } else {
                (ui_kit::tokens::TEXT_MUTED, self.lang.t("server.stopped"))
            };
            ui.label(ui_kit::Text::Label.rich(text).color(color));
        });
        if a != ui_kit::ChromeAction::None {
            action = a;
        }
        if toggle {
            self.toggle_server(now, service_running, service_installed);
        }
        match action {
            ui_kit::ChromeAction::Settings => self.show_settings = true,
            ui_kit::ChromeAction::About => self.show_about = true,
            ui_kit::ChromeAction::Language => self.show_language = true,
            ui_kit::ChromeAction::Update => self.show_update = true,
            ui_kit::ChromeAction::None => {}
        }

        ui_kit::content(ctx, true, |ui| match self.section {
            Section::Shares => crate::ui::shares::show(self, ui),
            Section::Iso => crate::ui::iso_page::show(self, ui),
            Section::Access => crate::ui::access::show(self, ui),
            Section::Licenses => crate::ui::licenses_page::show(self, ui),
            Section::Server => crate::ui::server_page::show(self, ui),
        });

        self.kit_windows(ctx);
        crate::ui::pxe_ports::dialog(self, ctx);
        self.poll_pxe_task(ctx);
        self.toasts.show(ctx);
        self.zones.end_frame(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // PXE de ce programme seulement : le service système (Linux) continue sans fenêtre.
        if let Some(p) = self.pxe.take() {
            p.stop();
        }
        self.stop_server();
    }
}

/// Linux : le PXE tourne dans un service système (ports réservés, voir `server::pxe::host`).
pub const PXE_HOST: bool = cfg!(target_os = "linux");

/// Préparation du PXE qui demande les droits d'administration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PxeTask {
    /// Installation du service système (Linux).
    Prepare,
    /// Règles du pare-feu Windows.
    Firewall,
    /// Retrait du service système (Linux).
    Remove,
}

/// État du PXE montré dans l'onglet.
#[derive(Clone, Debug, PartialEq)]
pub enum PxeView {
    Stopped,
    /// Installation du service (fenêtre des droits d'administration).
    Preparing,
    /// Demandé, le service démarre.
    Starting,
    /// Demandé, mais le service système ne donne pas signe de vie.
    Waiting,
    Running(crate::server::pxe::PxeStatus),
    Failed(String),
}

/// Signature de l'exécutable, lue en arrière-plan au démarrage (sceau dans À propos).
fn spawn_signature_check() -> Receiver<ui_kit::SignatureBadge> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        use rusty_core::signature::{check_self, Signature};
        let badge = match check_self() {
            Signature::Trusted { signer, timestamped } => ui_kit::SignatureBadge::Signed { signer, timestamped },
            Signature::Unknown(_) if !cfg!(windows) => ui_kit::SignatureBadge::Unsupported,
            _ => ui_kit::SignatureBadge::NotSigned,
        };
        let _ = tx.send(badge);
    });
    rx
}

/// État du réglage « Démarrer avec l'ordinateur » : (installé ? `None` tant qu'inconnu, action
/// en cours).
fn app_service_state(app: &App) -> (Option<bool>, bool) {
    app.service.as_ref().map(|c| (c.installed(), c.busy())).unwrap_or((None, false))
}
