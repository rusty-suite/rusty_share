//! Onglet « ISO / PXE » : bibliothèque d'images disque, **séparée des partages de
//! documents** (son propre dossier racine, sa page web `/iso`, son propre accès). Le
//! démarrage réseau (PXE) viendra dans cet onglet.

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
    ui_kit::banner(ui, Tone::Info, &lang.t("iso.pxe_later"), None);
}
