//! Onglet « ISO / PXE » : bibliothèque d'images disque, **séparée des partages de
//! documents** (son propre dossier racine, sa page web `/iso`, son propre accès), et
//! démarrage réseau (PXE) des images de la bibliothèque, service démarré à part.

use crate::app::App;
use rusty_ui::{self as ui_kit, tokens as tk, Text, Tone};
use std::path::PathBuf;

/// Résumé du dossier (nombre d'images, taille totale), relu au plus toutes les 10 s.
#[derive(Clone, Default)]
struct Summary {
    root: PathBuf,
    at: f64,
    count: usize,
    total: u64,
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    let cfg = app.cfg();
    ui.label(Text::Caption.rich(lang.t("iso.tab_intro")).color(tk::TEXT_SECONDARY));
    let mut iso = cfg.iso.clone();
    let mut changed = false;
    ui_kit::card(ui, |ui| {
        let v = if iso.enabled { lang.t("server.on") } else { lang.t("server.off") };
        ui_kit::setting_row(ui, &lang.t("iso.enabled"), Some(&lang.t("iso.enabled_help")), |ui| {
            changed |= ui_kit::slider2(ui, &mut iso.enabled, &v).changed();
        });
        ui.label(Text::Label.rich(lang.t("iso.root")).color(tk::TEXT_SECONDARY));
        let mut root = iso.root.display().to_string();
        match ui_kit::path_field(ui, "iso_root", &mut root, true) {
            ui_kit::PathAction::Browse => {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    iso.root = dir;
                    changed = true;
                }
            }
            _ if root != iso.root.display().to_string() => {
                iso.root = root.into();
                changed = true;
            }
            _ => {}
        }
        let v = if iso.open_lan { lang.t("server.on") } else { lang.t("server.off") };
        ui_kit::setting_row(ui, &lang.t("iso.open_lan"), Some(&lang.t("iso.open_lan_help")), |ui| {
            changed |= ui_kit::slider2(ui, &mut iso.open_lan, &v).changed();
        });
    });
    if changed {
        app.edit(|c| c.iso = iso.clone());
    }
    // État du dossier : images trouvées, ou dossier absent.
    if iso.root.as_os_str().is_empty() {
        ui_kit::banner(ui, Tone::Info, &lang.t("iso.no_root"), None);
    } else if !iso.root.is_dir() {
        ui_kit::banner(ui, Tone::Warning, &lang.tf("iso.root_missing", &[("path", &iso.root.display().to_string())]), None);
    } else {
        let now = ui.input(|i| i.time);
        let id = egui::Id::new("iso_summary");
        let mut sum: Summary = ui.ctx().data(|d| d.get_temp(id)).unwrap_or_default();
        if sum.root != iso.root || now - sum.at > 10.0 || sum.at == 0.0 {
            let files = crate::server::iso::scan(&iso.root);
            sum = Summary { root: iso.root.clone(), at: now.max(0.001), count: files.len(), total: files.iter().map(|f| f.size).sum() };
            ui.ctx().data_mut(|d| d.insert_temp(id, sum.clone()));
        }
        let text = lang.tf("iso.summary", &[("n", &sum.count.to_string()), ("size", &crate::server::web::human(sum.total))]);
        let tone = if sum.count == 0 { Tone::Warning } else { Tone::Success };
        ui_kit::banner(ui, tone, &text, Some(&lang.t("iso.web_hint")));
    }
    if iso.open_lan {
        ui_kit::banner(ui, Tone::Warning, &lang.t("iso.open_lan_warning"), None);
    }
    pxe_section(app, ui);
}

/// Démarrage réseau (PXE) : état, **un seul bouton** « Lancer le PXE » (qui prépare aussi
/// ce qu'il faut : service système sous Linux, pare-feu), réglages repliés dans « Options ».
fn pxe_section(app: &mut App, ui: &mut egui::Ui) {
    use crate::app::PxeView;
    let lang = app.lang.clone();
    ui.add_space(tk::SPACE_3);
    ui.label(Text::Overline.rich(lang.t("pxe.title")).color(tk::TEXT_SECONDARY));
    ui.label(Text::Caption.rich(lang.t("pxe.intro")).color(tk::TEXT_SECONDARY));
    let view = app.pxe_view();
    let active = app.pxe_active();
    let busy = app.pxe_task.is_some();
    if matches!(view, PxeView::Preparing | PxeView::Starting | PxeView::Waiting) {
        // Le service système écrit son état toutes les 2 s : on relit sans attendre un clic.
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
    }
    ui_kit::card(ui, |ui| {
        match &view {
            PxeView::Running(st) => {
                ui_kit::banner(ui, Tone::Success, &lang.tf("pxe.running", &[("address", &st.address.to_string())]), Some(&lang.t("pxe.running_help")));
                ui_kit::copy_value(ui, "pxe_menu", &st.menu);
                for (part, status) in [("DHCP", &st.dhcp), ("TFTP", &st.tftp)] {
                    match status {
                        Ok(()) => {
                            ui.label(Text::Caption.rich(lang.tf("pxe.part_ok", &[("part", part)])).color(tk::SUCCESS));
                        }
                        Err(e) => ui_kit::banner(ui, Tone::Warning, &lang.tf("pxe.part_failed", &[("part", part)]), Some(&format!("{e} — {}", lang.t("pxe.port_help")))),
                    }
                }
            }
            PxeView::Preparing => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(Text::Body.rich(lang.t("pxe.preparing")).color(tk::TEXT_PRIMARY));
                });
                ui.add(egui::Label::new(Text::Caption.rich(lang.t("pxe.preparing_text")).color(tk::TEXT_SECONDARY)).wrap());
            }
            PxeView::Starting => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(Text::Body.rich(lang.t("pxe.starting")).color(tk::TEXT_SECONDARY));
                });
            }
            PxeView::Waiting => ui_kit::banner(ui, Tone::Warning, &lang.t("pxe.host_waiting"), None),
            PxeView::Failed(e) => ui_kit::banner(ui, Tone::Error, &lang.t("pxe.error"), Some(e)),
            PxeView::Stopped => {
                ui.label(Text::Body.rich(lang.t("pxe.stopped")).color(tk::TEXT_SECONDARY));
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (label, kind) = if active { (lang.t("pxe.stop"), ui_kit::ButtonKind::Secondary) } else { (lang.t("pxe.start"), ui_kit::ButtonKind::Primary) };
            if ui_kit::button_enabled(ui, !busy, &label, kind).clicked() {
                if active {
                    app.stop_pxe();
                } else {
                    app.start_pxe();
                }
            }
        });
    });
    // Ports occupés par d'autres programmes : lesquels, et les arrêter.
    super::pxe_ports::section(app, ui);
    pxe_options(app, ui, active, busy);
}

/// Options du PXE, repliées par défaut (appliquées au prochain lancement).
fn pxe_options(app: &mut App, ui: &mut egui::Ui, active: bool, busy: bool) {
    let lang = app.lang.clone();
    let id = egui::Id::new("pxe_options_open");
    let mut open = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let caret = if open { ui_kit::icons::CARET_DOWN } else { ui_kit::icons::CARET_RIGHT };
    if ui_kit::button(ui, &format!("{caret} {}", lang.t("pxe.options")), ui_kit::ButtonKind::Quiet).clicked() {
        open = !open;
        ui.ctx().data_mut(|d| d.insert_temp(id, open));
    }
    if !open {
        return;
    }
    let mut s = app.cfg().iso.pxe.clone();
    let mut changed = false;
    let mut remove_host = false;
    ui_kit::card(ui, |ui| {
        let v = if s.auto_start { lang.t("server.on") } else { lang.t("server.off") };
        ui_kit::setting_row(ui, &lang.t("pxe.auto_start"), Some(&lang.t("pxe.auto_start_help")), |ui| {
            changed |= ui_kit::slider2(ui, &mut s.auto_start, &v).changed();
        });
        ui.add_enabled_ui(!active, |ui| {
            ui_kit::setting_row(ui, &lang.t("pxe.http_port"), Some(&lang.t("pxe.http_port_help")), |ui| {
                changed |= ui.add(egui::DragValue::new(&mut s.http_port).range(1024..=65535)).changed();
            });
            let cards = crate::server::net_cards();
            let mut labels = vec![lang.t("pxe.main_card")];
            labels.extend(cards.iter().map(|c| c.label.clone()));
            let mut idx = cards.iter().position(|c| c.id == s.interface).map(|i| i + 1).unwrap_or(0);
            ui_kit::setting_row(ui, &lang.t("pxe.card"), Some(&lang.t("pxe.card_help")), |ui| {
                if ui_kit::select(ui, "pxe_card", &mut idx, &labels) {
                    s.interface = if idx == 0 { String::new() } else { cards[idx - 1].id.clone() };
                    changed = true;
                }
            });
        });
        // Linux : service système installé au premier lancement ; le retirer referme aussi
        // les ports du pare-feu.
        if crate::app::PXE_HOST && crate::server::pxe::host::installed() {
            ui_kit::row_separator(ui);
            ui_kit::setting_row(ui, &lang.t("pxe.host_title"), Some(&lang.t("pxe.host_help")), |ui| {
                if ui_kit::button_enabled(ui, !busy, &lang.t("pxe.host_remove"), ui_kit::ButtonKind::Secondary).clicked() {
                    remove_host = true;
                }
            });
        }
        ui.add(egui::Label::new(Text::Caption.rich(lang.t("pxe.limits")).color(tk::TEXT_MUTED)).wrap());
    });
    if changed {
        app.edit(|c| c.iso.pxe = s.clone());
    }
    if remove_host {
        app.remove_pxe_host();
    }
}
