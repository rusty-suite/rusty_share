//! Partages : dossiers ou lecteurs entiers (clé USB, disque externe) mis à disposition.

use crate::app::App;
use crate::config::valid_share_name;
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, TextField, Tone};
use std::path::PathBuf;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    ui.label(Text::Caption.rich(lang.t("shares.intro")).color(tk::TEXT_SECONDARY));
    let cfg = app.cfg();
    if cfg.shares.is_empty() {
        ui_kit::banner(ui, Tone::Info, &lang.t("shares.none"), Some(&lang.t("shares.none_text")));
    }
    let mut remove = None;
    let mut toggle = None;
    for (i, s) in cfg.shares.iter().enumerate() {
        ui_kit::card(ui, |ui| {
            let mut ro = s.read_only;
            let value = if ro { lang.t("shares.read_only") } else { lang.t("shares.writable") };
            let missing = !s.path.is_dir();
            let mut help = s.path.display().to_string();
            if missing {
                help = format!("{help} ({})", lang.t("shares.missing"));
            }
            ui_kit::setting_row(ui, &s.name, Some(&help), |ui| {
                if ui_kit::icon_button(ui, ui_kit::icons::TRASH, &lang.t("shares.remove")).clicked() {
                    remove = Some(i);
                }
                if ui_kit::slider2(ui, &mut ro, &value).changed() {
                    toggle = Some((i, ro));
                }
            });
        });
    }
    if let Some((i, ro)) = toggle {
        app.edit(|c| c.shares[i].read_only = ro);
    }
    if let Some(i) = remove {
        app.edit(|c| {
            let name = c.shares.remove(i).name;
            // Les droits sur un partage retiré n'ont plus de sens.
            for a in &mut c.accounts {
                a.rights.remove(&name);
            }
            for k in &mut c.keys {
                k.rights.remove(&name);
            }
        });
    }

    ui.label(Text::Overline.rich(lang.t("shares.add_title")).color(tk::TEXT_SECONDARY));
    ui_kit::card(ui, |ui| {
        ui.label(Text::Label.rich(lang.t("shares.path")).color(tk::TEXT_SECONDARY));
        if ui_kit::path_field(ui, "share_path", &mut app.forms.share_path, true) == ui_kit::PathAction::Browse {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                app.forms.share_path = dir.display().to_string();
                if app.forms.share_name.is_empty() {
                    app.forms.share_name = suggest_name(&dir);
                }
            }
        }
        let name_ok = valid_share_name(app.forms.share_name.trim()) && !cfg.shares.iter().any(|s| s.name == app.forms.share_name.trim());
        let err = (!app.forms.share_name.is_empty() && !name_ok).then(|| lang.t("shares.name_invalid"));
        TextField { label: Some(&lang.t("shares.name")), help: Some(&lang.t("shares.name_help")), error: err.as_deref(), mono: true, ..Default::default() }
            .show(ui, &mut app.forms.share_name);
        let path = PathBuf::from(app.forms.share_path.trim());
        let ok = name_ok && path.is_dir();
        if ui_kit::button_enabled(ui, ok, &lang.t("shares.add"), ButtonKind::Primary).clicked() {
            let name = app.forms.share_name.trim().to_string();
            app.add_share(name, path);
            app.forms.share_name.clear();
            app.forms.share_path.clear();
        }
    });
}

/// Nom proposé à partir du dossier (ou de la lettre de lecteur) : caractères d'adresse sûrs.
fn suggest_name(dir: &std::path::Path) -> String {
    let raw = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.display().to_string().trim_end_matches(['\\', '/', ':']).to_string() + "-drive");
    let s: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
    s.trim_matches('-').chars().take(40).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_names_are_valid() {
        assert_eq!(suggest_name(std::path::Path::new("/home/x/Mes Photos")), "Mes-Photos");
        assert!(valid_share_name(&suggest_name(std::path::Path::new("/home/x/Mes Photos"))));
    }
}
