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
    let mut iso_toggle = None;
    for (i, s) in cfg.shares.iter().enumerate() {
        ui_kit::card(ui, |ui| {
            let mut ro = s.read_only;
            let value = if ro { lang.t("shares.read_only") } else { lang.t("shares.writable") };
            let help = if s.is_collection() {
                let names: Vec<String> = s.files.iter().filter_map(|f| f.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
                let missing = s.files.iter().filter(|f| !f.is_file()).count();
                let mut h = format!("{} : {}", lang.tf("shares.files_count", &[("n", &s.files.len().to_string())]), names.join(", "));
                if missing > 0 {
                    h.push_str(&format!(" ({})", lang.tf("shares.files_missing", &[("n", &missing.to_string())])));
                }
                h
            } else if s.path.is_dir() {
                s.path.display().to_string()
            } else {
                format!("{} ({})", s.path.display(), lang.t("shares.missing"))
            };
            ui_kit::setting_row(ui, &s.name, Some(&help), |ui| {
                if ui_kit::icon_button(ui, ui_kit::icons::TRASH, &lang.t("shares.remove")).clicked() {
                    remove = Some(i);
                }
                // Un partage de fichiers reste en lecture seule.
                ui.add_enabled_ui(!s.is_collection(), |ui| {
                    if ui_kit::slider2(ui, &mut ro, &value).changed() {
                        toggle = Some((i, ro));
                    }
                });
            });
            // Bibliothèque ISO : page des images disque du dossier avec leurs empreintes.
            if !s.is_collection() {
                let mut iso = s.iso;
                let v = if iso { lang.t("server.on") } else { lang.t("server.off") };
                ui_kit::setting_row(ui, &lang.t("iso.library"), Some(&lang.t("iso.toggle_help")), |ui| {
                    if ui_kit::slider2(ui, &mut iso, &v).changed() {
                        iso_toggle = Some((i, iso));
                    }
                });
            }
        });
    }
    if let Some((i, iso)) = iso_toggle {
        app.edit(|c| c.shares[i].iso = iso);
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
    // Plusieurs dossiers ou lecteurs, ou des fichiers, en une fois.
    ui_kit::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if ui_kit::button_icon(ui, ui_kit::icons::FOLDER, &lang.t("shares.add_folders"), ButtonKind::Primary).clicked() {
                if let Some(dirs) = rfd::FileDialog::new().pick_folders() {
                    app.add_folders(dirs);
                }
            }
            if ui_kit::button_icon(ui, ui_kit::icons::FILE, &lang.t("shares.add_files"), ButtonKind::Secondary).clicked() {
                if let Some(files) = rfd::FileDialog::new().pick_files() {
                    app.add_files(files);
                }
            }
        });
        ui.label(Text::Caption.rich(lang.t("shares.files_help")).color(tk::TEXT_MUTED));
    });

    // Lecteurs détectés : clés USB, disques externes, partitions.
    let drives = detected_drives();
    let shared: Vec<PathBuf> = cfg.shares.iter().map(|s| s.path.clone()).collect();
    let free: Vec<PathBuf> = drives.into_iter().filter(|d| !shared.contains(d)).collect();
    ui.label(Text::Overline.rich(lang.t("shares.drives_title")).color(tk::TEXT_SECONDARY));
    ui_kit::card(ui, |ui| {
        if free.is_empty() {
            ui.label(Text::Caption.rich(lang.t("shares.drives_none")).color(tk::TEXT_MUTED));
            return;
        }
        for d in &free {
            let mut on = app.forms.drives_checked.contains(d);
            if ui.checkbox(&mut on, d.display().to_string()).changed() {
                if on { app.forms.drives_checked.insert(d.clone()); } else { app.forms.drives_checked.remove(d); }
            }
        }
        let n = app.forms.drives_checked.iter().filter(|d| free.contains(d)).count();
        let label = lang.tf("shares.share_checked", &[("n", &n.to_string())]);
        if ui_kit::button_enabled(ui, n > 0, &label, ButtonKind::Primary).clicked() {
            let chosen: Vec<PathBuf> = app.forms.drives_checked.iter().filter(|d| free.contains(d)).cloned().collect();
            app.add_folders(chosen);
            app.forms.drives_checked.clear();
        }
    });

    ui.label(Text::Overline.rich(lang.t("shares.manual_title")).color(tk::TEXT_SECONDARY));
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

/// Lecteurs présents : lettres de lecteur sous Windows, points de montage amovibles
/// sous Linux (`/media`, `/run/media`, `/mnt`).
pub fn detected_drives() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        // A: et B: (lecteurs de disquettes) ne sont pas interrogés : l'accès peut bloquer.
        ('C'..='Z').map(|l| PathBuf::from(format!("{l}:\\"))).filter(|p| p.is_dir()).collect()
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/proc/mounts")
            .map(|m| {
                m.lines()
                    .filter_map(|l| l.split_whitespace().nth(1))
                    .filter(|p| p.starts_with("/media/") || p.starts_with("/run/media/") || p.starts_with("/mnt/"))
                    .map(|p| PathBuf::from(p.replace("\\040", " ")))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Nom proposé à partir du dossier (ou de la lettre de lecteur) : caractères d'adresse sûrs.
pub fn suggest_name(dir: &std::path::Path) -> String {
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
