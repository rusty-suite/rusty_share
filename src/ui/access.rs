//! Accès : comptes (mot de passe) et clés d'accès (lien ou identifiant WebDAV « key »),
//! droit par partage pour chacun.

use crate::app::App;
use crate::auth;
use crate::config::{AccessKey, Account, Right};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, TextField, Tone};
use std::collections::BTreeMap;

/// Grille « partage → droit » ; renvoie les droits modifiés s'il y a eu un changement.
fn rights_grid(ui: &mut egui::Ui, app: &App, id: &str, shares: &[String], rights: &BTreeMap<String, Right>) -> Option<BTreeMap<String, Right>> {
    let labels: Vec<String> = Right::ALL.iter().map(|r| app.lang.t(r.key())).collect();
    let mut changed = None;
    egui::Grid::new(("rights", id)).num_columns(2).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
        for s in shares {
            ui.label(Text::Body.rich(s).color(tk::TEXT_PRIMARY));
            let current = rights.get(s).copied().unwrap_or_default();
            let mut idx = Right::ALL.iter().position(|r| *r == current).unwrap_or(0);
            if ui_kit::select(ui, (id, s), &mut idx, &labels) {
                let mut r = changed.clone().unwrap_or_else(|| rights.clone());
                r.insert(s.clone(), Right::ALL[idx]);
                changed = Some(r);
            }
            ui.end_row();
        }
    });
    changed
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    ui.label(Text::Caption.rich(lang.t("access.intro")).color(tk::TEXT_SECONDARY));
    let cfg = app.cfg();
    let shares: Vec<String> = cfg.shares.iter().map(|s| s.name.clone()).collect();
    if shares.is_empty() {
        ui_kit::banner(ui, Tone::Info, &lang.t("access.no_share"), None);
    }
    if let Some((label, key)) = app.forms.new_key.clone() {
        // Lien complet si le serveur tourne (https/http, nom mDNS ou IP, port), sinon la clé seule.
        let link = match app.server.as_ref().and_then(|s| s.info.urls.first()) {
            Some(base) => auth::connection_link(base, &key),
            None => key,
        };
        ui_kit::banner(ui, Tone::Warning, &lang.tf("access.link_created", &[("label", &label)]), Some(&lang.t("access.link_once")));
        ui_kit::copy_value(ui, "new_key", &link);
        if ui_kit::button(ui, &lang.t("access.key_hide"), ButtonKind::Secondary).clicked() {
            app.forms.new_key = None;
        }
    }

    // ── Comptes ────────────────────────────────────────────────────────────────
    ui.label(Text::Overline.rich(lang.t("access.accounts")).color(tk::TEXT_SECONDARY));
    let mut account_edit: Option<(usize, BTreeMap<String, Right>)> = None;
    let mut account_remove = None;
    let mut admin_toggle = None;
    for (i, a) in cfg.accounts.iter().enumerate() {
        ui_kit::card(ui, |ui| {
            let mut admin = a.admin;
            let value = if admin { lang.t("access.admin") } else { lang.t("access.user") };
            ui_kit::setting_row(ui, &a.user, Some(&lang.t("access.account_help")), |ui| {
                if ui_kit::icon_button(ui, ui_kit::icons::TRASH, &lang.t("access.remove")).clicked() {
                    account_remove = Some(i);
                }
                if ui_kit::slider2(ui, &mut admin, &value).changed() {
                    admin_toggle = Some((i, admin));
                }
            });
            if let Some(r) = rights_grid(ui, app, &format!("a{i}"), &shares, &a.rights) {
                account_edit = Some((i, r));
            }
        });
    }
    if let Some((i, r)) = account_edit {
        app.edit(|c| c.accounts[i].rights = r);
    }
    if let Some((i, admin)) = admin_toggle {
        app.edit(|c| c.accounts[i].admin = admin);
    }
    if let Some(i) = account_remove {
        app.edit(|c| {
            c.accounts.remove(i);
        });
    }
    ui_kit::card(ui, |ui| {
        ui.label(Text::BodyStrong.rich(lang.t("access.add_account")).color(tk::TEXT_PRIMARY));
        TextField { label: Some(&lang.t("access.user_name")), ..Default::default() }.show(ui, &mut app.forms.user);
        ui_kit::password_field(ui, &mut app.forms.password, Some(&lang.t("access.password")), Some(&lang.tf("access.password_hint", &[("n", &auth::MIN_PASSWORD.to_string())])));
        let v = if app.forms.admin { lang.t("access.admin") } else { lang.t("access.user") };
        ui_kit::setting_row(ui, &lang.t("access.role"), Some(&lang.t("access.admin_help")), |ui| {
            ui_kit::slider2(ui, &mut app.forms.admin, &v);
        });
        let user = app.forms.user.trim().to_string();
        let ok = !user.is_empty()
            && !user.contains(':')
            && user != "key"
            && app.forms.password.chars().count() >= auth::MIN_PASSWORD
            && !cfg.accounts.iter().any(|a| a.user == user);
        if ui_kit::button_enabled(ui, ok, &lang.t("access.add"), ButtonKind::Primary).clicked() {
            match auth::hash_password(&app.forms.password) {
                Ok(hash) => {
                    let admin = app.forms.admin;
                    app.edit(|c| c.accounts.push(Account { user, password_hash: hash, admin, rights: Default::default() }));
                    app.forms.user.clear();
                    app.forms.password.clear();
                    app.forms.admin = false;
                }
                Err(e) => {
                    app.toasts.push(Tone::Error, lang.t("error.save"), e);
                }
            }
        }
    });

    // ── Clés d'accès ───────────────────────────────────────────────────────────
    ui.label(Text::Overline.rich(lang.t("access.keys")).color(tk::TEXT_SECONDARY));
    ui.label(Text::Caption.rich(lang.t("access.keys_help")).color(tk::TEXT_SECONDARY));
    let mut key_edit: Option<(usize, BTreeMap<String, Right>)> = None;
    let mut key_remove = None;
    let mut key_renew = None;
    for (i, k) in cfg.keys.iter().enumerate() {
        ui_kit::card(ui, |ui| {
            ui_kit::setting_row(ui, &k.label, None, |ui| {
                if ui_kit::button(ui, &lang.t("access.new_link"), ButtonKind::Secondary).clicked() {
                    key_renew = Some(k.label.clone());
                }
                if ui_kit::icon_button(ui, ui_kit::icons::TRASH, &lang.t("access.revoke")).clicked() {
                    key_remove = Some(i);
                }
            });
            if let Some(r) = rights_grid(ui, app, &format!("k{i}"), &shares, &k.rights) {
                key_edit = Some((i, r));
            }
        });
    }
    if let Some((i, r)) = key_edit {
        app.edit(|c| c.keys[i].rights = r);
    }
    if let Some(label) = key_renew {
        // L'ancienne empreinte est remplacée : l'ancien lien cesse de fonctionner.
        let mut fresh = None;
        app.edit(|c| fresh = auth::regenerate_key(c, &label));
        app.forms.new_key = fresh.map(|k| (label, k));
    }
    if let Some(i) = key_remove {
        app.edit(|c| {
            c.keys.remove(i);
        });
    }
    ui_kit::card(ui, |ui| {
        TextField { label: Some(&lang.t("access.key_label")), hint: Some(&lang.t("access.key_label_hint")), ..Default::default() }.show(ui, &mut app.forms.key_label);
        let label = app.forms.key_label.trim().to_string();
        let ok = !label.is_empty() && !cfg.keys.iter().any(|k| k.label == label);
        if ui_kit::button_enabled(ui, ok, &lang.t("access.create_key"), ButtonKind::Primary).clicked() {
            let key = auth::random_token();
            let hash = auth::key_hash(&key);
            let l = label.clone();
            app.edit(|c| c.keys.push(AccessKey { label: l, key_hash: hash, rights: Default::default() }));
            app.forms.new_key = Some((label, key));
            app.forms.key_label.clear();
        }
    });
}
