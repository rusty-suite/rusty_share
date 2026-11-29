//! Accès depuis l'extérieur : réglage, état de la redirection de port, adresse publique,
//! consignes manuelles, et fenêtre d'avertissement de risque avant l'activation.

use crate::app::App;
use crate::remote::{self, Failure, IpKind, PublicIp, Status};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, Tone};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    let cfg = app.cfg();
    ui.label(Text::Overline.rich(lang.t("remote.title")).color(tk::TEXT_SECONDARY));
    ui_kit::card(ui, |ui| {
        ui.label(Text::Caption.rich(lang.t("remote.intro")).color(tk::TEXT_SECONDARY));
        let mut on = cfg.remote.enabled;
        let v = if on { lang.t("server.on") } else { lang.t("server.off") };
        ui_kit::setting_row(ui, &lang.t("remote.enable"), Some(&lang.t("remote.enable_help")), |ui| {
            ui_kit::slider2(ui, &mut on, &v);
        });
        if on != cfg.remote.enabled {
            if on {
                // Activation : jamais directement, d'abord l'avertissement de risque.
                app.show_remote_warning = true;
                app.remote_ack = false;
            } else {
                app.edit(|c| c.remote.enabled = false);
            }
        }
        if !cfg.remote.enabled {
            return;
        }
        ui_kit::banner(ui, Tone::Warning, &lang.t("remote.warn_title"), Some(&lang.t("remote.warn_text")));

        // Adresse publique : réglage du service externe (désactivé par défaut).
        let mut lookup = cfg.remote.public_ip_lookup;
        let v = if lookup { lang.t("server.on") } else { lang.t("server.off") };
        ui_kit::setting_row(ui, &lang.t("remote.lookup"), Some(&lang.tf("remote.lookup_help", &[("service", remote::PUBLIC_IP_SERVICE)])), |ui| {
            ui_kit::slider2(ui, &mut lookup, &v);
        });
        if lookup != cfg.remote.public_ip_lookup {
            app.edit(|c| c.remote.public_ip_lookup = lookup);
        }

        // État de la redirection.
        let Some(m) = &app.remote else {
            ui.label(Text::Caption.rich(lang.t("remote.needs_server")).color(tk::TEXT_MUTED));
            return;
        };
        match m.status() {
            Status::Working => {
                ui.label(Text::Caption.rich(lang.t("remote.working")).color(tk::TEXT_MUTED));
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
            }
            Status::Mapped { port, public } => {
                ui_kit::banner(ui, Tone::Success, &lang.tf("remote.mapped", &[("port", &port.to_string())]), None);
                public_address(ui, &lang, &public, port, cfg.server.https);
            }
            Status::Failed { failure, manual, public } => {
                let reason = match &failure {
                    Failure::Refused(r) => lang.tf(failure.key(), &[("reason", r)]),
                    _ => lang.t(failure.key()),
                };
                ui_kit::banner(ui, Tone::Warning, &lang.t("remote.failed"), Some(&reason));
                ui.label(Text::Overline.rich(lang.t("remote.manual_title")).color(tk::TEXT_SECONDARY));
                let steps = lang.tf(
                    "remote.manual_steps",
                    &[("protocol", manual.protocol), ("port", &manual.port.to_string()), ("ip", &manual.local_ip.to_string())],
                );
                ui.label(Text::Caption.rich(steps).color(tk::TEXT_PRIMARY));
                public_address(ui, &lang, &public, manual.port, cfg.server.https);
            }
        }
        ui.label(Text::Caption.rich(lang.t("remote.proxy_hint")).color(tk::TEXT_MUTED));
    });
}

/// Adresse publique (et sa provenance), avec les avertissements CGNAT / routeur en cascade.
fn public_address(ui: &mut egui::Ui, lang: &crate::lang::Lang, public: &PublicIp, port: u16, https: bool) {
    match public {
        PublicIp::Router(ip) | PublicIp::Service(ip) => {
            let source = if matches!(public, PublicIp::Router(_)) {
                lang.t("remote.ip_router")
            } else {
                lang.tf("remote.ip_service", &[("service", remote::PUBLIC_IP_SERVICE)])
            };
            ui.label(Text::Caption.rich(format!("{} ({source})", lang.t("remote.public_address"))).color(tk::TEXT_SECONDARY));
            let host = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
            let scheme = if https { "https" } else { "http" };
            ui_kit::copy_value(ui, "public_url", &format!("{scheme}://{host}:{port}/"));
            match public.kind() {
                Some(IpKind::Cgnat) => ui_kit::banner(ui, Tone::Warning, &lang.t("remote.cgnat_title"), Some(&lang.t("remote.cgnat"))),
                Some(IpKind::Private) => ui_kit::banner(ui, Tone::Warning, &lang.t("remote.private_title"), Some(&lang.t("remote.private_ip"))),
                _ => {}
            }
        }
        PublicIp::Unknown { lookup_off } => {
            let key = if *lookup_off { "remote.ip_unknown_off" } else { "remote.ip_unknown" };
            ui.label(Text::Caption.rich(lang.t(key)).color(tk::TEXT_MUTED));
        }
    }
}

/// Fenêtre d'avertissement : l'option n'est enregistrée qu'après confirmation explicite.
pub fn warning_dialog(app: &mut App, ctx: &egui::Context) {
    if !app.show_remote_warning {
        return;
    }
    let lang = app.lang.clone();
    let https = app.cfg().server.https;
    let mut open = true;
    let mut ack_box = app.remote_ack;
    let ack = app.remote_ack;
    let (mut confirm, mut cancel) = (false, false);
    ui_kit::dialog(
        ctx,
        "remote_warning",
        ui_kit::icons::WARNING,
        &lang.t("remote.risk_title"),
        &mut open,
        |ui| {
            ui.label(Text::Body.rich(lang.t("remote.risk_intro")).color(tk::TEXT_PRIMARY));
            for key in ["remote.risk_exposure", "remote.risk_passwords", "remote.risk_updates", "remote.risk_https"] {
                ui.label(Text::Caption.rich(format!("- {}", lang.t(key))).color(tk::TEXT_SECONDARY));
            }
            if !https {
                ui_kit::banner(ui, Tone::Error, &lang.t("remote.risk_https_needed"), None);
            }
            ui.add_space(tk::SPACE_2);
            ui.checkbox(&mut ack_box, lang.t("remote.risk_ack"));
        },
        |ui| {
            // Activation impossible sans HTTPS : un mot de passe ne doit pas traverser Internet en clair.
            if ui_kit::button_enabled(ui, ack && https, &lang.t("remote.risk_enable"), ButtonKind::Primary).clicked() {
                confirm = true;
            }
            if ui_kit::button(ui, &lang.t("remote.risk_cancel"), ButtonKind::Secondary).clicked() {
                cancel = true;
            }
        },
    );
    app.remote_ack = ack_box;
    if confirm {
        app.edit(|c| c.remote.enabled = true);
    }
    if confirm || cancel || !open {
        app.show_remote_warning = false;
        app.remote_ack = false;
    }
}
