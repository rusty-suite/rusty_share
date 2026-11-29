//! État de Rusty Share et châssis de la charte. L'application est la console
//! d'administration locale : partages, accès, serveur.

use crate::config::{Config, Share};
use crate::lang::{self, Lang};
use crate::server::Server;
use rusty_core::settings::CommonSettings;
use rusty_core::update::{self, Release};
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Shares,
    Access,
    Server,
}

pub const SECTIONS: [(Section, &str, &str); 3] = [
    (Section::Shares, "nav.shares", ui_kit::icons::FOLDER),
    (Section::Access, "nav.access", ui_kit::icons::VPN),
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
    /// Clé tout juste créée : montrée une seule fois.
    pub new_key: Option<(String, String)>,
    /// Lecteurs détectés cochés pour un partage groupé.
    pub drives_checked: std::collections::BTreeSet<PathBuf>,
    pub port: String,
    /// Limites de la vue web (saisies texte : upload Mo, zip Mo, zip éléments, jours de corbeille).
    pub web: [String; 4],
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
    pub server_error: Option<String>,
    pub logo: Logo,
    pub toasts: ui_kit::Toasts,
    pub zones: ui_kit::Zones,
    pub show_language: bool,
    pub show_about: bool,
    pub show_settings: bool,
    pub show_update: bool,
    pub online: Option<bool>,
    net_rx: Option<Receiver<bool>>,
    lang_rx: Option<Receiver<Result<usize, String>>>,
    pub update: Option<Release>,
    update_rx: Option<Receiver<Result<Option<Release>, String>>>,
    pub install_rx: Option<Receiver<Result<(), String>>>,
    args_rx: Receiver<Vec<String>>,
    pub section: Section,
    pub forms: Forms,
    pub firewall: crate::ui::firewall::State,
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
        ui_kit::install(&cc.egui_ctx);
        let tr = lang.clone();
        ui_kit::set_texts(&cc.egui_ctx, ui_kit::KitTexts::from_lookup(|k| tr.t(k)));
        let mut logo = Logo::new(LogoAnim::Scan);
        logo.play_launch(0.0);
        let config = Config::load(&work_dir);
        let port = config.server.port.to_string();
        let web = [config.web.max_upload_mb, config.web.zip_max_mb, config.web.zip_max_entries, config.web.trash_days].map(|v| v.to_string());
        let mut app = Self {
            ctx: cc.egui_ctx.clone(),
            remote: None,
            show_remote_warning: false,
            remote_ack: false,
            lang,
            work_dir,
            settings,
            config: Arc::new(RwLock::new(config)),
            server: None,
            server_error: None,
            logo,
            toasts: ui_kit::Toasts::default(),
            zones: ui_kit::Zones::default(),
            show_language: false,
            show_about: false,
            show_settings: false,
            show_update: false,
            online: None,
            net_rx: Some(rusty_core::net::check_in_background(user_agent())),
            lang_rx: None,
            update: None,
            update_rx: None,
            install_rx: None,
            args_rx,
            section: Section::Shares,
            forms: Forms { port, web, ..Forms::default() },
            firewall: Default::default(),
        };
        if let Some(v) = rolled_back {
            let text = app.lang.tf("kit.update_restored_text", &[("version", &v)]);
            app.toasts.push(Tone::Warning, app.lang.t("kit.update_restored"), text);
        }
        if app.settings.autostart {
            app.start_server(0.0);
        }
        app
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

    pub fn start_server(&mut self, now: f64) {
        if self.server.is_some() {
            return;
        }
        // La page d'administration web peut demander un arrêt ou un redémarrage : on réveille la fenêtre.
        let ctx = self.ctx.clone();
        let wake: crate::server::Wake = Arc::new(move || ctx.request_repaint());
        match Server::start_with(self.config.clone(), self.work_dir.clone(), self.lang.clone(), Some(wake)) {
            Ok(s) => {
                self.server = Some(s);
                self.server_error = None;
                self.logo.finish(true, now);
            }
            Err(e) => {
                self.server_error = Some(e);
                self.logo.finish(false, now);
            }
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
                    std::thread::spawn(move || {
                        let _ = tx.send(update::check(APP_ID, APP_ID, VERSION, &user_agent()).map_err(|e| e.to_string()));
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
        if let Some(result) = self.update_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.update_rx = None;
            match result {
                Ok(release) => self.update = release,
                Err(e) => log::warn!("Vérification des mises à jour impossible : {e}"),
            }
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
        let Some(req) = self.server.as_ref().and_then(|s| s.take_request()) else { return };
        self.stop_server();
        match req {
            ControlRequest::Stop => {
                self.toasts.push(Tone::Info, self.lang.t("server.stopped_web"), String::new());
            }
            ControlRequest::Restart => {
                self.start_server(now);
                self.toasts.push(Tone::Info, self.lang.t("server.restarted_web"), String::new());
            }
        }
    }

    fn start_install(&mut self) {
        let Some(release) = self.update.clone() else { return };
        let (dir, ua) = (self.work_dir.clone(), user_agent());
        let checksum_text = self.lang.t("kit.update_checksum");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = update::install(&release, VERSION, &dir, &ua).map_err(|e| match e {
                update::UpdateError::Checksum => checksum_text,
                other => other.to_string(),
            });
            let _ = tx.send(r);
        });
        self.install_rx = Some(rx);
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
        ui_kit::about_window(ctx, &mut self.show_about, &tr, &info, LICENSE, REPOSITORY, AUTHORS);
        // Fenêtre Paramètres (rouage) : réglage « Rechercher les mises à jour », enregistré
        // avec les autres paramètres et lu au démarrage (voir `check_updates`).
        let mut show_settings = self.show_settings;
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
                ui_kit::update_toggle_row(
                    ui,
                    &mut check_updates,
                    &lang.t("kit.check_updates"),
                    &lang.t("kit.check_updates_help"),
                    &lang.t("kit.update_on"),
                    &lang.t("kit.update_off"),
                );
                crate::ui::firewall::show(firewall, ui, &lang);
            },
            |_| {},
        );
        self.show_settings = show_settings;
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
        let now = ctx.input(|i| i.time);
        self.zones.begin_frame(ctx);
        self.poll_kit(ctx);
        self.poll_web_requests(now);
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
        let running = self.server.is_some();
        let (label, kind) = if running {
            (self.lang.t("server.stop"), ui_kit::ButtonKind::Secondary)
        } else {
            (self.lang.t("server.start"), ui_kit::ButtonKind::Primary)
        };
        let mut toggle = false;
        let a = ui_kit::toolbar(ctx, &title, |ui| {
            if ui_kit::button(ui, &label, kind).clicked() {
                toggle = true;
            }
            let (color, text) = if running { (ui_kit::tokens::SUCCESS, self.lang.t("server.running")) } else { (ui_kit::tokens::TEXT_MUTED, self.lang.t("server.stopped")) };
            ui.label(ui_kit::Text::Label.rich(text).color(color));
        });
        if a != ui_kit::ChromeAction::None {
            action = a;
        }
        if toggle {
            if running { self.stop_server() } else { self.start_server(now) }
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
            Section::Access => crate::ui::access::show(self, ui),
            Section::Server => crate::ui::server_page::show(self, ui),
        });

        self.kit_windows(ctx);
        self.toasts.show(ctx);
        self.zones.end_frame(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop_server();
    }
}
