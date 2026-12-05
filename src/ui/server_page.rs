//! Serveur : adresses d'accès, HTTPS, nom de machine, réseau local, certificat,
//! montage en lecteur réseau.

use crate::app::App;
use crate::config::dns_label;
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, TextField, Tone};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    ui.label(Text::Caption.rich(lang.t("server.intro")).color(tk::TEXT_SECONDARY));
    if let Some(e) = &app.server_error {
        ui_kit::banner(ui, Tone::Error, &lang.t("server.start_failed"), Some(e));
    }

    // ── Mode service (standard Rusty Suite) ───────────────────────────────────
    if service_section(app, ui) {
        ui_kit::banner(ui, Tone::Info, &lang.t("service.gui_disabled"), None);
    }

    // ── Adresses ───────────────────────────────────────────────────────────────
    if let Some(s) = &app.server {
        let info = s.info.clone();
        ui.label(Text::Overline.rich(lang.t("server.addresses")).color(tk::TEXT_SECONDARY));
        ui_kit::card(ui, |ui| {
            for (i, url) in info.urls.iter().enumerate() {
                ui_kit::copy_value(ui, ("url", i), url);
            }
            if let Some(fp) = &info.fingerprint {
                ui.label(Text::Caption.rich(lang.t("server.fingerprint")).color(tk::TEXT_SECONDARY));
                ui.label(Text::MonoSmall.rich(fp).color(tk::TEXT_PRIMARY));
                ui.label(Text::Caption.rich(lang.t("server.self_signed")).color(tk::TEXT_MUTED));
            }
            if let Some(first) = info.urls.first() {
                let dav = format!("{first}dav/<{}>/", lang.t("server.share_placeholder"));
                ui.label(Text::Caption.rich(lang.tf("server.dav_hint", &[("url", &dav)])).color(tk::TEXT_SECONDARY));
            }
        });
    } else {
        ui_kit::banner(ui, Tone::Info, &lang.t("server.not_running"), Some(&lang.t("server.not_running_text")));
    }

    // ── Réglages ───────────────────────────────────────────────────────────────
    let running = app.server.is_some();
    let cfg = app.cfg();
    let mut s = cfg.server.clone();
    ui.label(Text::Overline.rich(lang.t("server.settings")).color(tk::TEXT_SECONDARY));
    if running {
        ui.label(Text::Caption.rich(lang.t("server.stop_to_change")).color(tk::TEXT_MUTED));
    }
    ui.add_enabled_ui(!running, |ui| {
        ui_kit::card(ui, |ui| {
            let v = if s.https { lang.t("server.on") } else { lang.t("server.off") };
            ui_kit::setting_row(ui, &lang.t("server.https"), Some(&lang.t("server.https_help")), |ui| {
                ui_kit::slider2(ui, &mut s.https, &v);
            });
            ui_kit::row_separator(ui);
            let v = if s.lan { lang.t("server.lan_on") } else { lang.t("server.lan_off") };
            ui_kit::setting_row(ui, &lang.t("server.lan"), Some(&lang.t("server.lan_help")), |ui| {
                ui_kit::slider2(ui, &mut s.lan, &v);
            });
            if s.lan {
                // Carte réseau dédiée : sépare le partage des autres réseaux de l'ordinateur.
                ui_kit::row_separator(ui);
                let cards = crate::server::net_cards();
                let mut dedicated = !s.interface.is_empty();
                let v = if dedicated { lang.t("server.on") } else { lang.t("server.off") };
                ui_kit::setting_row(ui, &lang.t("server.dedicated"), Some(&lang.t("server.dedicated_help")), |ui| {
                    ui_kit::slider2(ui, &mut dedicated, &v);
                });
                if dedicated {
                    let mut labels: Vec<String> = cards.iter().map(|c| c.label.clone()).collect();
                    if s.interface.is_empty() {
                        // Première activation : la carte principale est proposée.
                        let main = crate::server::main_card_id();
                        s.interface = cards.iter().find(|c| Some(&c.id) == main.as_ref()).or(cards.first()).map(|c| c.id.clone()).unwrap_or_default();
                    }
                    let mut idx = cards.iter().position(|c| c.id == s.interface);
                    if idx.is_none() && !s.interface.is_empty() {
                        // Carte enregistrée mais débranchée : on la garde visible et signalée.
                        labels.push(format!("{} ({})", s.interface, lang.t("server.card_missing")));
                        idx = Some(labels.len() - 1);
                    }
                    let mut i = idx.unwrap_or(0);
                    ui_kit::setting_row(ui, &lang.t("server.card"), None, |ui| {
                        ui_kit::select(ui, "card", &mut i, &labels);
                    });
                    // Index au-delà des cartes présentes = carte débranchée : on la garde.
                    if let Some(c) = cards.get(i) {
                        s.interface = c.id.clone();
                    }
                } else {
                    s.interface.clear();
                }
            }
            ui_kit::row_separator(ui);
            let mut announce = !s.machine_name.is_empty();
            let v = if announce { lang.t("server.on") } else { lang.t("server.off") };
            ui_kit::setting_row(ui, &lang.t("server.announce"), Some(&lang.t("server.announce_help")), |ui| {
                ui_kit::slider2(ui, &mut announce, &v);
            });
            if announce {
                if s.machine_name.is_empty() {
                    s.machine_name = crate::config::default_machine_name();
                }
                let mut name = s.machine_name.clone();
                TextField {
                    label: Some(&lang.t("server.machine_name")),
                    help: Some(&lang.tf("server.machine_name_help", &[("name", &format!("{}.local", dns_label(&name)))])),
                    mono: true,
                    ..Default::default()
                }
                .show(ui, &mut name);
                let cleaned = dns_label(&name);
                if !cleaned.is_empty() {
                    s.machine_name = cleaned;
                }
            } else {
                s.machine_name.clear();
            }
            ui_kit::row_separator(ui);
            TextField { label: Some(&lang.t("server.port")), help: Some(&lang.t("server.port_help")), mono: true, width: Some(160.0), ..Default::default() }
                .show(ui, &mut app.forms.port);
            if let Ok(p) = app.forms.port.trim().parse::<u16>() {
                if p >= 1 {
                    s.port = p;
                }
            }
            ui_kit::row_separator(ui);
            let before = app.settings.autostart;
            let v = if app.settings.autostart { lang.t("server.on") } else { lang.t("server.off") };
            ui_kit::setting_row(ui, &lang.t("server.autostart"), Some(&lang.t("server.autostart_help")), |ui| {
                ui_kit::slider2(ui, &mut app.settings.autostart, &v);
            });
            if before != app.settings.autostart {
                app.save_settings();
            }
        });
    });
    if s != cfg.server {
        app.edit(|c| c.server = s);
    }

    // ── Limites de la vue web (appliquées tout de suite, même serveur en marche) ──
    ui.label(Text::Overline.rich(lang.t("server.web_title")).color(tk::TEXT_SECONDARY));
    ui_kit::card(ui, |ui| {
        let fields = [("server.web_upload_max", 0), ("server.web_zip_max", 1), ("server.web_zip_entries", 2), ("server.web_trash_days", 3)];
        let mut web = cfg.web.clone();
        for (i, (key, idx)) in fields.iter().enumerate() {
            if i > 0 {
                ui_kit::row_separator(ui);
            }
            TextField { label: Some(&lang.t(key)), mono: true, width: Some(160.0), ..Default::default() }.show(ui, &mut app.forms.web[*idx]);
            // Saisie invalide ou vide : l'ancienne valeur est conservée.
            if let Ok(v) = app.forms.web[*idx].trim().parse::<u32>() {
                match idx {
                    0 => web.max_upload_mb = v,
                    1 => web.zip_max_mb = v,
                    2 => web.zip_max_entries = v,
                    _ => web.trash_days = v,
                }
            }
        }
        ui.label(Text::Caption.rich(lang.t("server.web_help")).color(tk::TEXT_MUTED));
        if web != cfg.web {
            app.edit(|c| c.web = web);
        }
    });

    // ── Accès depuis l'extérieur (désactivé par défaut) ──
    crate::ui::remote::show(app, ui);

    // ── Certificat pour les autres appareils ───────────────────────────────────
    if cfg.server.https {
        ui.label(Text::Overline.rich(lang.t("server.certificate")).color(tk::TEXT_SECONDARY));
        ui_kit::card(ui, |ui| {
            ui.label(Text::Caption.rich(lang.t("server.certificate_help")).color(tk::TEXT_SECONDARY));
            let cert = app.work_dir.join("tls").join("cert.pem");
            if ui_kit::button_enabled(ui, cert.is_file(), &lang.t("server.export_cert"), ButtonKind::Secondary).clicked() {
                if let Some(dest) = rfd::FileDialog::new().set_file_name("rusty_share.crt").add_filter("Certificate", &["crt"]).save_file() {
                    match std::fs::copy(&cert, &dest) {
                        Ok(_) => app.toasts.push(Tone::Success, lang.t("server.cert_saved"), dest.display().to_string()),
                        Err(e) => app.toasts.push(Tone::Error, lang.t("error.save"), e.to_string()),
                    };
                }
            }
            // Comment retirer le certificat des autres appareils (rien n'est installé par ce programme).
            ui.label(Text::Caption.rich(lang.t("server.certificate_remove")).color(tk::TEXT_MUTED));
        });
    }
}

/// Panneau « Mode service » (même panneau que les autres serveurs Rusty Suite) ; renvoie
/// `true` si le partage tourne en service.
fn service_section(app: &mut App, ui: &mut egui::Ui) -> bool {
    use rusty_server::service::{Action, Controller, Service, State};
    use rusty_ui::{ServiceAction, ServiceLabels, ServiceView};
    let lang = app.lang.clone();
    if app.service.is_none() {
        app.service = Service::current(crate::app::APP_ID, crate::app::APP_NAME, &app.work_dir).map(Controller::new);
    }
    let Some(ctrl) = app.service.as_mut() else { return false };
    if let Some((action, result)) = ctrl.tick() {
        let key = match action {
            Action::Install => "service.installed",
            Action::Restart => "service.restarted",
            Action::Uninstall => "service.removed",
        };
        match result {
            Ok(()) => app.toasts.push(Tone::Success, lang.t(key), String::new()),
            Err(e) => app.toasts.push(Tone::Error, lang.t("service.failed"), e),
        };
    }
    ui.ctx().request_repaint_after(std::time::Duration::from_secs(2));
    let view = match ctrl.state() {
        None => ServiceView::Unknown,
        Some(State::NotInstalled) => ServiceView::NotInstalled,
        Some(State::Stopped) => ServiceView::Stopped,
        Some(State::Running(s)) => {
            let since = chrono::DateTime::from_timestamp(s.started as i64, 0).map(|d| d.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M").to_string()).unwrap_or_default();
            ServiceView::Running { since, urls: s.urls.clone() }
        }
    };
    let running = matches!(view, ServiceView::Running { .. });
    let busy = ctrl.busy();
    let t = |k: &str| lang.t(k);
    let (title, help, unknown, not_installed, stopped, running_t, install, restart, uninstall, working) =
        (t("service.title"), t("service.help"), t("service.unknown"), t("service.not_installed"), t("service.stopped"), t("service.running"), t("service.install"), t("service.restart"), t("service.uninstall"), t("service.working"));
    let labels = ServiceLabels { title: &title, help: &help, unknown: &unknown, not_installed: &not_installed, stopped: &stopped, running: &running_t, install: &install, restart: &restart, uninstall: &uninstall, working: &working };
    ui.label(Text::Overline.rich(lang.t("service.title")).color(tk::TEXT_SECONDARY));
    let mut chosen = None;
    ui_kit::card(ui, |ui| chosen = rusty_ui::service_panel(ui, &labels, &view, busy));
    if let Some(a) = chosen {
        // Installer : le serveur de la fenêtre s'arrête d'abord (le service prend le port).
        if a == ServiceAction::Install {
            app.stop_server();
        }
        let action = match a {
            ServiceAction::Install => Action::Install,
            ServiceAction::Restart => Action::Restart,
            ServiceAction::Uninstall => Action::Uninstall,
        };
        if let Some(c) = app.service.as_mut() {
            c.run(action);
        }
    }
    running
}
