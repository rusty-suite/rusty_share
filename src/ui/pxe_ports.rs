//! Ports du démarrage réseau (PXE) tenus par un autre programme : lesquels, par quel
//! **service Windows** (nom affiché et nom court) ou quel programme, et un bouton pour
//! l'arrêter (confirmation, puis demande des droits d'administration de Windows). Le PXE en
//! marche redémarre ensuite pour reprendre les ports libérés.
//!
//! La recherche (API Windows, voir `server::pxe::ports`) tourne dans un fil, relancée toutes les
//! `REFRESH_SECS` tant que l'onglet est affiché.

use crate::app::App;
use crate::server::pxe::ports::{self, Owner, Proto};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, Tone};
use std::sync::mpsc::{channel, Receiver};

/// Intervalle de relecture des ports (secondes).
const REFRESH_SECS: f64 = 10.0;

/// Un port nécessaire au PXE tenu par d'autres programmes.
#[derive(Clone, Debug)]
pub struct Busy {
    pub proto: Proto,
    pub port: u16,
    /// Partie du PXE qui en a besoin (DHCP, TFTP, HTTP).
    pub role: &'static str,
    pub owners: Vec<Owner>,
}

/// Arrêt demandé, en attente de confirmation.
#[derive(Clone, Debug)]
pub enum Stop {
    Service { name: String, label: String },
    Process { pid: u32, label: String },
}

#[derive(Default)]
pub struct PortsUi {
    pub busy: Vec<Busy>,
    rx: Option<Receiver<Vec<Busy>>>,
    at: f64,
    confirm: Option<Stop>,
    action: Option<Receiver<Result<(), String>>>,
}

/// Ports nécessaires : DHCP (67, 4011), TFTP (69), HTTP (réglable).
fn needed(http_port: u16) -> [(Proto, u16, &'static str); 4] {
    [(Proto::Udp, 67, "DHCP"), (Proto::Udp, 4011, "DHCP"), (Proto::Udp, 69, "TFTP"), (Proto::Tcp, http_port, "HTTP")]
}

/// Relance la recherche si elle est trop ancienne (dans un fil).
fn refresh(app: &mut App, ctx: &egui::Context, force: bool) {
    let now = ctx.input(|i| i.time);
    let http_port = app.cfg().iso.pxe.http_port;
    let p = &mut app.pxe_ports;
    if let Some(rx) = &p.rx {
        if let Ok(busy) = rx.try_recv() {
            p.busy = busy;
            p.rx = None;
        }
        return;
    }
    if !force && p.at > 0.0 && now - p.at < REFRESH_SECS {
        return;
    }
    p.at = now;
    let ports = needed(http_port);
    let (tx, rx) = channel();
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let busy = ports
            .iter()
            .filter_map(|&(proto, port, role)| {
                let owners = ports::owners(proto, port);
                (!owners.is_empty()).then_some(Busy { proto, port, role, owners })
            })
            .collect();
        let _ = tx.send(busy);
        ctx.request_repaint();
    });
    p.rx = Some(rx);
}

/// Carte « Ports occupés » de l'onglet PXE (rien si tout est libre).
pub fn section(app: &mut App, ui: &mut egui::Ui) {
    refresh(app, ui.ctx(), false);
    ui.ctx().request_repaint_after(std::time::Duration::from_secs(REFRESH_SECS as u64));
    // Résultat d'un arrêt demandé.
    if let Some(r) = app.pxe_ports.action.as_ref().and_then(|rx| rx.try_recv().ok()) {
        app.pxe_ports.action = None;
        match r {
            Ok(()) => {
                app.toasts.push(Tone::Success, app.lang.t("pxe.port_freed"), String::new());
                // Le PXE en marche reprend les ports libérés.
                if app.pxe.is_some() {
                    app.stop_pxe();
                    app.start_pxe();
                }
            }
            Err(e) => {
                app.toasts.push(Tone::Error, app.lang.t("pxe.port_stop_failed"), e);
            }
        }
        refresh(app, ui.ctx(), true);
    }
    if app.pxe_ports.busy.is_empty() {
        return;
    }
    let lang = app.lang.clone();
    let busy = app.pxe_ports.busy.clone();
    let working = app.pxe_ports.action.is_some();
    ui_kit::card(ui, |ui| {
        ui_kit::banner(ui, Tone::Warning, &lang.t("pxe.ports_busy"), Some(&lang.t("pxe.ports_busy_help")));
        for b in &busy {
            for o in &b.owners {
                ui_kit::row_separator(ui);
                // Port et programme sur une ligne, nom du service en dessous (passe à la ligne),
                // bouton ensuite : la carte garde la largeur de la page.
                ui.horizontal_wrapped(|ui| {
                    ui.label(Text::Mono.rich(format!("{} {} ({})", b.proto.label(), b.port, b.role)).color(tk::TEXT_SECONDARY));
                    ui.label(Text::Caption.rich(format!("{} · PID {}", o.exe, o.pid)).color(tk::TEXT_MUTED));
                });
                let key = if o.services.is_empty() { "pxe.port_program" } else { "pxe.port_service" };
                ui.add(egui::Label::new(Text::Body.rich(lang.tf(key, &[("name", &o.label())])).color(tk::TEXT_PRIMARY)).wrap());
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(!working && cfg!(windows), |ui| {
                        if o.services.is_empty() {
                            if ui_kit::button(ui, &lang.t("pxe.port_end_program"), ButtonKind::Secondary).clicked() {
                                app.pxe_ports.confirm = Some(Stop::Process { pid: o.pid, label: o.label() });
                            }
                        } else {
                            for s in &o.services {
                                let text = if o.services.len() > 1 { lang.tf("pxe.port_stop_named", &[("name", &s.name)]) } else { lang.t("pxe.port_stop_service") };
                                if ui_kit::button(ui, &text, ButtonKind::Secondary).clicked() {
                                    let label = if s.display.is_empty() { s.name.clone() } else { format!("{} ({})", s.display, s.name) };
                                    app.pxe_ports.confirm = Some(Stop::Service { name: s.name.clone(), label });
                                }
                            }
                        }
                    });
                    if working {
                        ui.spinner();
                    }
                });
            }
        }
    });
}

/// Avertissement propre à certains services (clé de langue), sinon `None`.
fn side_effect(service: &str) -> Option<&'static str> {
    match service.to_ascii_lowercase().as_str() {
        // Partage de connexion Internet : aussi le réseau de WSL, Hyper-V et du point d'accès mobile.
        "sharedaccess" => Some("pxe.port_ics_warning"),
        "hns" | "vmms" => Some("pxe.port_hyperv_warning"),
        _ => None,
    }
}

/// Fenêtre de confirmation de l'arrêt (appelée à chaque image).
pub fn dialog(app: &mut App, ctx: &egui::Context) {
    let Some(stop) = app.pxe_ports.confirm.clone() else { return };
    let lang = app.lang.clone();
    let mut open = true;
    let (mut go, mut cancel) = (false, false);
    let (title, text) = match &stop {
        Stop::Service { label, .. } => (lang.t("pxe.port_stop_service"), lang.tf("pxe.port_stop_confirm", &[("name", label)])),
        Stop::Process { label, .. } => (lang.t("pxe.port_end_program"), lang.tf("pxe.port_end_confirm", &[("name", label)])),
    };
    ui_kit::dialog(
        ctx,
        "pxe_port_stop",
        ui_kit::icons::WARNING,
        &title,
        &mut open,
        |ui| {
            ui.set_max_width(460.0);
            ui.add(egui::Label::new(Text::Body.rich(text).color(tk::TEXT_PRIMARY)).wrap());
            // Services dont l'arrêt a des effets connus ailleurs : on le dit avant.
            if let Stop::Service { name, .. } = &stop {
                if let Some(key) = side_effect(name) {
                    ui_kit::banner(ui, Tone::Warning, &lang.t(key), None);
                }
            }
            ui.add(egui::Label::new(Text::Caption.rich(lang.t("pxe.port_admin")).color(tk::TEXT_SECONDARY)).wrap());
        },
        |ui| {
            if ui_kit::button(ui, &title, ButtonKind::Primary).clicked() {
                go = true;
            }
            if ui_kit::button(ui, &lang.t("pxe.port_cancel"), ButtonKind::Secondary).clicked() {
                cancel = true;
            }
        },
    );
    if go {
        let (tx, rx) = channel();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let r = match stop {
                Stop::Service { name, .. } => ports::stop_service(&name),
                Stop::Process { pid, .. } => ports::end_process(pid),
            };
            let _ = tx.send(r);
            ctx2.request_repaint();
        });
        app.pxe_ports.action = Some(rx);
        app.pxe_ports.confirm = None;
        log::info!("PXE : arrêt d'un programme qui tient un port demandé");
        return;
    }
    if cancel || !open {
        app.pxe_ports.confirm = None;
    }
}
