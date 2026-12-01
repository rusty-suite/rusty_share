//! Onglet « Licences » : clés de licence partagées (réglages, comptes autorisés) et
//! supervision en direct de la file d'attente (postes occupés, attente, temps moyens,
//! bouton « Terminer » pour débloquer une session).

use crate::app::App;
use crate::licenses::{human_secs, EndReason, License, MountState, Vendor};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, TextField, Tone};
use std::time::Instant;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    // Vue vivante : rafraîchie même sans mouvement de souris.
    ui.ctx().request_repaint_after(std::time::Duration::from_secs(2));
    ui.label(Text::Caption.rich(lang.t("licenses.app_intro")).color(tk::TEXT_SECONDARY));
    let cfg = app.cfg();
    if app.server.is_none() {
        ui_kit::banner(ui, Tone::Info, &lang.t("licenses.server_off"), None);
    }

    // ── Supervision ────────────────────────────────────────────────────────────
    ui.label(Text::Overline.rich(lang.t("licenses.queue_title")).color(tk::TEXT_SECONDARY));
    // File du serveur en marche (vide quand il est arrêté).
    let broker = app.server.as_ref().map(|s| s.licenses.clone()).unwrap_or_default();
    let now = Instant::now();
    let view = broker.view(now);
    let mut kill = None;
    if cfg.licenses.is_empty() {
        ui_kit::card(ui, |ui| {
            ui.label(Text::Body.rich(lang.t("licenses.none")).color(tk::TEXT_MUTED));
        });
    }
    for lic in &cfg.licenses {
        let s = broker.stats(&lic.name);
        let used = view.iter().filter(|m| m.license == lic.name && m.state == MountState::Active).count();
        let waiting = view.iter().filter(|m| m.license == lic.name && matches!(m.state, MountState::Queued { .. })).count();
        ui_kit::card(ui, |ui| {
            ui.label(Text::Label.rich(&lic.name).color(tk::TEXT_PRIMARY));
            ui.label(Text::Body.rich(lang.tf("licenses.usage", &[("used", &used.to_string()), ("seats", &lic.seats.to_string()), ("waiting", &waiting.to_string())])).color(tk::TEXT_SECONDARY));
            ui.label(
                Text::Caption
                    .rich(lang.tf(
                        "licenses.stats",
                        &[
                            ("served", &s.served.to_string()),
                            ("wait", &human_secs(s.avg_wait_secs.round() as u64)),
                            ("session", &human_secs(s.avg_session_secs.round() as u64)),
                            ("connect", &format!("{:.0}", s.avg_connect_ms)),
                        ],
                    ))
                    .color(tk::TEXT_MUTED),
            );
            let rows: Vec<_> = view.iter().filter(|m| m.license == lic.name).collect();
            if rows.is_empty() {
                ui.label(Text::Caption.rich(lang.t("licenses.queue_empty")).color(tk::TEXT_MUTED));
                return;
            }
            egui::Grid::new(("queue", &lic.name)).num_columns(7).striped(true).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                for h in ["licenses.col_state", "licenses.col_user", "licenses.col_client", "licenses.col_wait", "licenses.col_active", "licenses.col_idle", ""] {
                    ui.label(Text::Caption.rich(if h.is_empty() { String::new() } else { lang.t(h) }).color(tk::TEXT_MUTED));
                }
                ui.end_row();
                for m in rows {
                    let state = match &m.state {
                        MountState::Active => lang.t("licenses.state_active"),
                        MountState::Queued { position } => lang.tf("licenses.state_queued", &[("position", &position.to_string())]),
                        MountState::Ended { reason } => lang.t(reason.key()),
                    };
                    let color = if m.state == MountState::Active { tk::SUCCESS } else { tk::WARNING };
                    ui.label(Text::Body.rich(state).color(color));
                    ui.label(Text::Body.rich(&m.user).color(tk::TEXT_PRIMARY));
                    ui.label(Text::Mono.rich(&m.client).color(tk::TEXT_SECONDARY));
                    ui.label(Text::Body.rich(human_secs(m.waited_secs)));
                    ui.label(Text::Body.rich(if m.state == MountState::Active { human_secs(m.active_secs) } else { "-".into() }));
                    ui.label(Text::Body.rich(format!("{} · {}", human_secs(m.idle_secs), lang.tf("licenses.connections", &[("n", &m.connections.to_string())]))));
                    if ui_kit::button(ui, &lang.t("licenses.kill"), ButtonKind::Secondary).on_hover_text(lang.t("licenses.kill_help")).clicked() {
                        kill = Some(m.id);
                    }
                    ui.end_row();
                }
            });
        });
    }
    if let Some(id) = kill {
        if broker.end(id, EndReason::Killed, &cfg.licenses, Instant::now()) {
            log::info!("Supervision des licences (application) : session {id} terminée");
            app.toasts.push(Tone::Info, lang.t("licenses.killed"), String::new());
        }
    }

    // ── Réglages des licences ──────────────────────────────────────────────────
    ui.label(Text::Overline.rich(lang.t("licenses.settings_title")).color(tk::TEXT_SECONDARY));
    let vendors: Vec<String> = Vendor::ALL.iter().map(|v| lang.t(v.key())).collect();
    let users: Vec<String> = cfg.accounts.iter().map(|a| a.user.clone()).collect();
    let mut changed: Option<(usize, License)> = None;
    let mut remove = None;
    for (i, lic) in cfg.licenses.iter().enumerate() {
        let mut l = lic.clone();
        ui_kit::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(ui_kit::icons::rich(ui_kit::icons::phosphor::KEY, 16.0));
                ui.label(Text::Label.rich(&l.name).color(tk::TEXT_PRIMARY));
            });
            let mut vi = Vendor::ALL.iter().position(|v| *v == l.vendor).unwrap_or(0);
            ui_kit::setting_row(ui, &lang.t("licenses.vendor"), Some(&lang.t("licenses.vendor_help")), |ui| {
                if ui_kit::select(ui, ("vendor", i), &mut vi, &vendors) {
                    let old_default = l.vendor.default_port();
                    l.vendor = Vendor::ALL[vi];
                    // Port encore réglé sur celui de l'ancien fabricant : suit le nouveau.
                    if l.port == old_default {
                        l.port = l.vendor.default_port();
                    }
                }
            });
            ui_kit::setting_row(ui, &lang.t("licenses.target"), Some(&lang.t("licenses.target_help")), |ui| {
                ui.add(egui::DragValue::new(&mut l.port).range(1..=65535));
                TextField { width: Some(140.0), mono: true, ..Default::default() }.show(ui, &mut l.host);
            });
            ui_kit::setting_row(ui, &lang.t("licenses.seats"), Some(&lang.t("licenses.seats_help")), |ui| {
                ui.add(egui::DragValue::new(&mut l.seats).range(1..=1000));
            });
            let mut idle_min = l.idle_release_secs / 60;
            ui_kit::setting_row(ui, &lang.t("licenses.idle"), Some(&lang.t("licenses.idle_help")), |ui| {
                if ui.add(egui::DragValue::new(&mut idle_min).range(0..=1440).suffix(" min")).changed() {
                    l.idle_release_secs = idle_min * 60;
                }
            });
            let mut max_min = l.max_session_secs / 60;
            ui_kit::setting_row(ui, &lang.t("licenses.max"), Some(&lang.t("licenses.max_help")), |ui| {
                if ui.add(egui::DragValue::new(&mut max_min).range(0..=10080).suffix(" min")).changed() {
                    l.max_session_secs = max_min * 60;
                }
            });
            ui.label(Text::Caption.rich(lang.t("licenses.accounts")).color(tk::TEXT_SECONDARY));
            if users.is_empty() {
                ui.label(Text::Caption.rich(lang.t("licenses.no_account")).color(tk::TEXT_MUTED));
            }
            ui.horizontal_wrapped(|ui| {
                for u in &users {
                    let mut on = l.accounts.contains(u);
                    if ui.checkbox(&mut on, u).changed() {
                        if on {
                            l.accounts.insert(u.clone());
                        } else {
                            l.accounts.remove(u);
                        }
                    }
                }
            });
            if ui_kit::button(ui, &lang.t("licenses.remove"), ButtonKind::Secondary).clicked() {
                remove = Some(i);
            }
        });
        if &l != lic {
            changed = Some((i, l));
        }
    }
    if let Some((i, l)) = changed {
        app.edit(|c| {
            if let Some(slot) = c.licenses.get_mut(i) {
                *slot = l;
            }
        });
    }
    if let Some(i) = remove {
        app.edit(|c| {
            if i < c.licenses.len() {
                c.licenses.remove(i);
            }
        });
    }

    // ── Ajout ─────────────────────────────────────────────────────────────────
    ui_kit::card(ui, |ui| {
        TextField { label: Some(&lang.t("licenses.new_name")), hint: Some(&lang.t("licenses.new_name_hint")), ..Default::default() }.show(ui, &mut app.forms.license_name);
        let name = app.forms.license_name.trim().to_string();
        let ok = crate::config::valid_share_name(&name) && cfg.license(&name).is_none();
        if ui_kit::button_enabled(ui, ok, &lang.t("licenses.add"), ButtonKind::Primary).clicked() {
            app.edit(|c| c.licenses.push(License::new(name, Vendor::CodeMeter)));
            app.forms.license_name.clear();
        }
        ui.label(Text::Caption.rich(lang.t("licenses.add_help")).color(tk::TEXT_MUTED));
    });
}
