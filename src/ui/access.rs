//! Accès : comptes (mot de passe) et clés d'accès (lien ou identifiant WebDAV « key »),
//! droit par partage pour chacun. Le mot de passe d'un compte se change ici, et le lien de
//! connexion d'une clé reste visible et copiable.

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
    let base = app.base_url();

    // ── Comptes ────────────────────────────────────────────────────────────────
    ui.label(Text::Overline.rich(lang.t("access.accounts")).color(tk::TEXT_SECONDARY));
    let mut account_edit: Option<(usize, BTreeMap<String, Right>)> = None;
    let mut account_remove = None;
    let mut admin_toggle = None;
    let mut password_open = None;
    let mut password_save = None;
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
                if app.forms.password_for.as_deref() != Some(a.user.as_str()) && ui_kit::button(ui, &lang.t("access.change_password"), ButtonKind::Secondary).clicked() {
                    password_open = Some(a.user.clone());
                }
            });
            if app.forms.password_for.as_deref() == Some(a.user.as_str()) {
                password_save = password_form(app, ui, &a.user);
            }
            if !shares.is_empty() {
                ui.label(Text::Caption.rich(lang.t("access.rights")).color(tk::TEXT_SECONDARY));
            }
            if let Some(r) = rights_grid(ui, app, &format!("a{i}"), &shares, &a.rights) {
                account_edit = Some((i, r));
            }
        });
    }
    if let Some(user) = password_open {
        app.forms.password_for = Some(user);
        app.forms.new_password.clear();
    }
    match password_save {
        Some(PasswordForm::Save(user)) => match auth::hash_password(&app.forms.new_password) {
            Ok(hash) => {
                app.edit(|c| {
                    if let Some(acc) = c.accounts.iter_mut().find(|a| a.user == user) {
                        acc.password_hash = hash;
                    }
                });
                app.toasts.push(Tone::Success, lang.tf("access.password_changed", &[("user", &user)]), String::new());
                app.forms.password_for = None;
                app.forms.new_password.clear();
            }
            Err(e) => {
                app.toasts.push(Tone::Error, lang.t("error.save"), e);
            }
        },
        Some(PasswordForm::Cancel) => {
            app.forms.password_for = None;
            app.forms.new_password.clear();
        }
        None => {}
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
            key_link(ui, &lang, i, &k.key, base.as_deref());
            if !shares.is_empty() {
                ui.label(Text::Caption.rich(lang.t("access.rights")).color(tk::TEXT_SECONDARY));
            }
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
        app.edit(|c| {
            auth::regenerate_key(c, &label);
        });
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
            app.edit(|c| c.keys.push(AccessKey::generate(&label)));
            app.forms.key_label.clear();
        }
    });
}

/// Lien de connexion d'une clé : complet si le serveur tourne, la clé seule sinon ; une
/// clé d'avant 0.13 (empreinte seule) n'a pas de lien affichable.
fn key_link(ui: &mut egui::Ui, lang: &crate::lang::Lang, i: usize, key: &str, base: Option<&str>) {
    if key.is_empty() {
        ui.label(Text::Caption.rich(lang.t("access.link_missing")).color(tk::TEXT_SECONDARY));
        return;
    }
    ui.label(Text::Caption.rich(lang.t("access.link")).color(tk::TEXT_SECONDARY));
    match base {
        Some(base) => {
            ui_kit::copy_value(ui, ("key_link", i), &auth::connection_link(base, key));
        }
        None => {
            ui_kit::copy_value(ui, ("key_link", i), key);
            ui.label(Text::Caption.rich(lang.t("access.link_offline")).color(tk::TEXT_SECONDARY));
        }
    }
    ui.label(Text::Caption.rich(lang.t("access.link_once")).color(tk::TEXT_MUTED));
}

/// Issue du formulaire de changement de mot de passe.
enum PasswordForm {
    Save(String),
    Cancel,
}

/// Saisie du nouveau mot de passe de `user` (longueur minimale vérifiée avant d'enregistrer).
fn password_form(app: &mut App, ui: &mut egui::Ui, user: &str) -> Option<PasswordForm> {
    let lang = app.lang.clone();
    ui_kit::password_field(ui, &mut app.forms.new_password, Some(&lang.t("access.new_password")), Some(&lang.tf("access.password_hint", &[("n", &auth::MIN_PASSWORD.to_string())])));
    let ok = app.forms.new_password.chars().count() >= auth::MIN_PASSWORD;
    let mut out = None;
    ui.horizontal(|ui| {
        if ui_kit::button_enabled(ui, ok, &lang.t("access.change_password"), ButtonKind::Primary).clicked() {
            out = Some(PasswordForm::Save(user.to_string()));
        }
        if ui_kit::button(ui, &lang.t("access.cancel"), ButtonKind::Secondary).clicked() {
            out = Some(PasswordForm::Cancel);
        }
    });
    out
}

#[cfg(test)]
mod tests {
    //! Onglet Accès piloté comme par une personne : clics simulés sur les boutons trouvés
    //! par leur texte (arbre d'accessibilité d'egui).
    use super::*;
    use crate::config::Config;
    use egui::{Event, PointerButton, Pos2, RawInput, Rect};

    fn input(events: Vec<Event>) -> RawInput {
        RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1200.0, 2400.0))), events, ..Default::default() }
    }

    /// Une image ; renvoie les éléments accessibles (texte, rectangle).
    fn frame(app: &mut App, events: Vec<Event>) -> Vec<(String, Rect)> {
        let ctx = app.ctx_for_tests();
        let out = ctx.run(input(events), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| show(app, ui));
            });
        });
        let Some(update) = out.platform_output.accesskit_update else { return vec![] };
        update
            .nodes
            .iter()
            .filter_map(|(_, n)| {
                let text = n.label().map(str::to_string).or_else(|| n.value().map(str::to_string))?;
                let b = n.bounds()?;
                Some((text, Rect::from_min_max(Pos2::new(b.x0 as f32, b.y0 as f32), Pos2::new(b.x1 as f32, b.y1 as f32))))
            })
            .collect()
    }

    fn click(app: &mut App, label: &str) {
        let nodes = frame(app, vec![]);
        let pos = nodes.iter().find(|(t, _)| t == label).unwrap_or_else(|| panic!("« {label} » absent : {:?}", nodes.iter().map(|n| &n.0).collect::<Vec<_>>())).1.center();
        let press = |pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Default::default() };
        frame(app, vec![Event::PointerMoved(pos)]);
        frame(app, vec![press(true)]);
        frame(app, vec![press(false)]);
        frame(app, vec![]);
    }

    fn app_with(cfg: Config) -> (App, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        cfg.save(dir.path()).unwrap();
        let lang = crate::lang::load(dir.path(), "EN_en");
        let app = App::for_tests(dir.path().to_path_buf(), lang);
        app.ctx_for_tests().enable_accesskit();
        (app, dir)
    }

    #[test]
    fn password_is_changed_from_the_account_card() {
        let hash = auth::hash_password("ancien-mot-de-passe").unwrap();
        let (mut app, _dir) = app_with(Config { accounts: vec![Account { user: "anna".into(), password_hash: hash, admin: false, rights: Default::default() }], ..Default::default() });
        click(&mut app, "Change the password");
        assert_eq!(app.forms.password_for.as_deref(), Some("anna"));
        // Saisie (le champ est un TextEdit du kit) puis enregistrement.
        app.forms.new_password = "nouveau-mot-de-passe".into();
        click(&mut app, "Change the password");
        let cfg = app.cfg();
        assert!(auth::login_password(&cfg, "anna", "nouveau-mot-de-passe").is_some());
        assert!(auth::login_password(&cfg, "anna", "ancien-mot-de-passe").is_none());
        assert_eq!(app.forms.password_for, None, "formulaire refermé");
        assert!(app.forms.new_password.is_empty(), "mot de passe effacé de la mémoire du formulaire");
    }

    #[test]
    fn key_link_stays_visible_and_a_new_link_replaces_it() {
        let k = AccessKey::generate("tablette");
        let old = k.key.clone();
        let (mut app, _dir) = app_with(Config { keys: vec![k], ..Default::default() });
        // Serveur arrêté : la clé seule est montrée (copiable).
        assert!(frame(&mut app, vec![]).iter().any(|(t, _)| t.contains(&old)), "clé visible");
        click(&mut app, "New connection link");
        let fresh = app.cfg().keys[0].key.clone();
        assert_ne!(fresh, old);
        assert!(auth::login_key(&app.cfg(), &old).is_none(), "ancien lien révoqué");
        assert!(frame(&mut app, vec![]).iter().any(|(t, _)| t.contains(&fresh)), "nouveau lien visible");
    }

    #[test]
    fn old_key_without_stored_link_says_so() {
        let mut k = AccessKey::generate("ancienne");
        k.key.clear();
        let (mut app, _dir) = app_with(Config { keys: vec![k], ..Default::default() });
        let texts = frame(&mut app, vec![]);
        let missing = app.lang.t("access.link_missing");
        assert!(texts.iter().any(|(t, _)| *t == missing));
    }
}
