//! Administration web : comptes, rôles, droits par partage, clés d'accès, partages
//! supplémentaires, redémarrage / arrêt du serveur.
//!
//! Règles de sécurité :
//! - réservé aux comptes administrateurs (jamais aux clés d'accès), jeton CSRF sur chaque
//!   requête qui modifie quelque chose, chaque action est journalisée ;
//! - un nouveau partage ne peut venir QUE d'un dossier déjà partagé depuis l'application
//!   de bureau : la page désigne un partage existant par son NOM, jamais un chemin. Aucune
//!   exploration du disque, aucun nouveau chemin ne peut entrer par le web ;
//! - garde-fous : on ne retire ni ne rétrograde son propre compte, et il reste toujours
//!   au moins un administrateur ;
//! - arrêt et redémarrage demandent une confirmation côté serveur (étape intermédiaire).
//!
//! La logique de modification (`apply`) est séparée de HTTP pour être testée seule.

use super::control::ControlRequest;
use super::web::{csrf, esc, forbidden, page, who, AppState, St};
use crate::auth::{self, Who};
use crate::config::{valid_share_name, AccessKey, Account, Config, Right, Share};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/admin", get(admin).post(admin_post)).route("/admin/server", post(server_action))
}

/// Refus d'une modification (chaque cas a son message traduit).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AdminError {
    Invalid,
    Exists,
    Password,
    /// Action sur son propre compte (retrait, rétrogradation).
    OwnAccount,
    /// Il doit toujours rester un administrateur.
    LastAdmin,
}

impl AdminError {
    fn code(self) -> &'static str {
        match self {
            AdminError::Invalid => "invalid",
            AdminError::Exists => "exists",
            AdminError::Password => "password",
            AdminError::OwnAccount => "own",
            AdminError::LastAdmin => "last_admin",
        }
    }
}

/// Résultat d'une modification réussie.
#[derive(Debug, PartialEq, Eq)]
pub struct Applied {
    /// Clé d'accès tout juste créée (montrée une seule fois, jamais journalisée).
    pub new_key: Option<String>,
    /// Ligne de journal (sans mot de passe ni clé).
    pub audit: String,
}

/// Nom de compte ou de clé acceptable (la page web et WebDAV l'utilisent tels quels).
fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 64 && !s.chars().any(char::is_control)
}

fn rights_from(cfg: &Config, form: &HashMap<String, String>) -> BTreeMap<String, Right> {
    cfg.shares
        .iter()
        .map(|s| {
            let r = match form.get(&format!("r:{}", s.name)).map(String::as_str) {
                Some("Read") => Right::Read,
                Some("ReadWrite") => Right::ReadWrite,
                _ => Right::None,
            };
            (s.name.clone(), r)
        })
        .collect()
}

fn admin_count(cfg: &Config) -> usize {
    cfg.accounts.iter().filter(|a| a.admin).count()
}

/// Applique une action d'administration. `actor` est le compte qui la demande.
/// En cas d'erreur, la configuration est laissée telle quelle.
pub fn apply(cfg: &mut Config, actor: &str, form: &HashMap<String, String>) -> Result<Applied, AdminError> {
    let get = |k: &str| form.get(k).map(String::as_str).unwrap_or("");
    let (kind, action, id) = (get("kind"), get("action"), get("id").trim().to_string());
    let backup = cfg.clone();
    let result = apply_inner(cfg, actor, form, kind, action, &id);
    // Invariant : il reste au moins un administrateur, quoi qu'il arrive.
    if result.is_err() || admin_count(cfg) == 0 {
        *cfg = backup;
        return result.and(Err(AdminError::LastAdmin));
    }
    result
}

fn apply_inner(cfg: &mut Config, actor: &str, form: &HashMap<String, String>, kind: &str, action: &str, id: &str) -> Result<Applied, AdminError> {
    let get = |k: &str| form.get(k).map(String::as_str).unwrap_or("");
    let done = |what: String| Ok(Applied { new_key: None, audit: what });
    match (kind, action) {
        ("account", "add") => {
            // « key » est l'identifiant WebDAV réservé aux clés d'accès.
            if !valid_label(id) || id == "key" {
                return Err(AdminError::Invalid);
            }
            if get("password").chars().count() < auth::MIN_PASSWORD {
                return Err(AdminError::Password);
            }
            if cfg.accounts.iter().any(|a| a.user == id) {
                return Err(AdminError::Exists);
            }
            let hash = auth::hash_password(get("password")).map_err(|_| AdminError::Invalid)?;
            let admin = get("role") == "admin" || get("admin") == "1";
            cfg.accounts.push(Account { user: id.to_string(), password_hash: hash, admin, rights: Default::default() });
            done(format!("compte créé : {id} ({})", if admin { "administrateur" } else { "utilisateur" }))
        }
        ("account", "save") => {
            let rights = rights_from(cfg, form);
            let admin = get("role") == "admin";
            let acc = cfg.accounts.iter_mut().find(|a| a.user == id).ok_or(AdminError::Invalid)?;
            // On ne se rétrograde pas soi-même : éviterait de se verrouiller dehors.
            if acc.user == actor && acc.admin && !admin {
                return Err(AdminError::OwnAccount);
            }
            let role_changed = acc.admin != admin;
            acc.admin = admin;
            acc.rights = rights;
            done(format!("compte modifié : {id} (rôle {}{})", if admin { "administrateur" } else { "utilisateur" }, if role_changed { ", changé" } else { "" }))
        }
        ("account", "password") => {
            if get("password").chars().count() < auth::MIN_PASSWORD {
                return Err(AdminError::Password);
            }
            let hash = auth::hash_password(get("password")).map_err(|_| AdminError::Invalid)?;
            let acc = cfg.accounts.iter_mut().find(|a| a.user == id).ok_or(AdminError::Invalid)?;
            acc.password_hash = hash;
            done(format!("mot de passe changé : {id}"))
        }
        ("account", "remove") => {
            if id == actor {
                return Err(AdminError::OwnAccount);
            }
            let before = cfg.accounts.len();
            cfg.accounts.retain(|a| a.user != id);
            if cfg.accounts.len() == before {
                return Err(AdminError::Invalid);
            }
            done(format!("compte supprimé : {id}"))
        }
        ("key", "add") => {
            if !valid_label(id) {
                return Err(AdminError::Invalid);
            }
            if cfg.keys.iter().any(|k| k.label == id) {
                return Err(AdminError::Exists);
            }
            let k = AccessKey::generate(id);
            let key = k.key.clone();
            cfg.keys.push(k);
            Ok(Applied { new_key: Some(key), audit: format!("clé d'accès créée : {id}") })
        }
        // Nouveau lien : l'ancien cesse de fonctionner (clé perdue, ou créée avant 0.13).
        ("key", "renew") => {
            let key = auth::regenerate_key(cfg, id).ok_or(AdminError::Invalid)?;
            Ok(Applied { new_key: Some(key), audit: format!("nouveau lien pour la clé : {id}") })
        }
        ("key", "save") => {
            let rights = rights_from(cfg, form);
            let k = cfg.keys.iter_mut().find(|k| k.label == id).ok_or(AdminError::Invalid)?;
            k.rights = rights;
            done(format!("droits de la clé modifiés : {id}"))
        }
        ("key", "remove") => {
            let before = cfg.keys.len();
            cfg.keys.retain(|k| k.label != id);
            if cfg.keys.len() == before {
                return Err(AdminError::Invalid);
            }
            done(format!("clé d'accès supprimée : {id}"))
        }
        // Nouveau partage : la source est le NOM d'un partage de dossier existant.
        ("share", "create") => {
            if !valid_share_name(id) {
                return Err(AdminError::Invalid);
            }
            if cfg.share(id).is_some() {
                return Err(AdminError::Exists);
            }
            let source = cfg.share(get("source")).filter(|s| !s.is_collection()).ok_or(AdminError::Invalid)?;
            let mut share = Share::folder(id.to_string(), source.path.clone());
            share.read_only = get("read_only") == "1" || source.read_only;
            share.via_web = true;
            cfg.shares.push(share);
            done(format!("partage créé : {id} (depuis {})", get("source")))
        }
        // Seuls les partages créés depuis le web se retirent depuis le web ; ceux de
        // l'application de bureau ne se gèrent que là.
        ("share", "remove") => {
            if !cfg.share(id).is_some_and(|s| s.via_web) {
                return Err(AdminError::Invalid);
            }
            cfg.remove_share(id);
            done(format!("partage retiré : {id}"))
        }
        _ => Err(AdminError::Invalid),
    }
}

// ─── Pages ────────────────────────────────────────────────────────────────────

/// Administrateur connecté ; sinon redirection (sans session) ou refus journalisé.
fn admin_only(st: &AppState, headers: &HeaderMap) -> Result<(Who, String), Response> {
    let Some((w, session)) = who(st, headers) else { return Err(Redirect::to("/").into_response()) };
    if !auth::is_admin_now(&st.config(), &w) {
        log::warn!("Administration web refusée à {} (pas administrateur)", w.display());
        return Err(forbidden(st));
    }
    Ok((w, session))
}

fn right_select(st: &AppState, name: &str, current: Right, form: &str) -> String {
    let mut s = format!("<select name=\"{}\" form=\"{form}\">", esc(name));
    for r in Right::ALL {
        s.push_str(&format!("<option value=\"{:?}\"{}>{}</option>", r, if r == current { " selected" } else { "" }, esc(&st.t(r.key()))));
    }
    s.push_str("</select>");
    s
}

fn role_select(st: &AppState, admin: bool, form: &str) -> String {
    format!(
        "<select name=\"role\" form=\"{form}\"><option value=\"user\"{}>{}</option><option value=\"admin\"{}>{}</option></select>",
        if admin { "" } else { " selected" },
        esc(&st.t("web.role_user")),
        if admin { " selected" } else { "" },
        esc(&st.t("web.role_admin"))
    )
}

/// Message de retour (code court dans l'adresse -> texte traduit ; jamais de texte libre).
fn flash(st: &AppState, code: &str) -> String {
    let (key, ok) = match code {
        "ok" => ("web.admin_done", true),
        "invalid" => ("web.admin_err_invalid", false),
        "exists" => ("web.admin_err_exists", false),
        "password" => ("web.admin_err_password", false),
        "own" => ("web.admin_err_own", false),
        "last_admin" => ("web.admin_err_last", false),
        _ => return String::new(),
    };
    let text = if key == "web.admin_err_password" { st.tf(key, &[("min", &auth::MIN_PASSWORD.to_string())]) } else { st.t(key) };
    format!("<div class=\"card\"><span class=\"{}\">{}</span></div>", if ok { "muted" } else { "err" }, esc(&text))
}

#[derive(serde::Deserialize)]
struct AdminQuery {
    m: Option<String>,
}

/// Début des liens de connexion : l'adresse par laquelle l'administrateur joint le serveur
/// (en-tête `Host`, vérifié), donc une adresse qui fonctionne depuis le réseau.
fn link_base(st: &AppState, headers: &HeaderMap) -> String {
    let scheme = if st.https { "https" } else { "http" };
    let host = headers.get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).filter(|h| super::redirect::valid_host(h)).unwrap_or("localhost");
    format!("{scheme}://{host}/")
}

async fn admin(State(st): St, headers: HeaderMap, Query(q): Query<AdminQuery>) -> Response {
    let (_, session) = match admin_only(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let cfg = st.config();
    let token = csrf(&session);
    let base = link_base(&st, &headers);
    let share_names: Vec<&str> = cfg.shares.iter().map(|s| s.name.as_str()).collect();
    let head: String = share_names.iter().map(|s| format!("<th>{}</th>", esc(s))).collect();
    let (mut forms, mut n) = (String::new(), 0);
    // Une ligne = un formulaire vide (champs cachés) ; les commandes de la ligne s'y rattachent par `form=`.
    let mut row = |kind: &str, id: &str, label: String, role: Option<bool>, rights: &BTreeMap<String, Right>| -> String {
        n += 1;
        let f = format!("f{n}");
        forms.push_str(&format!(
            "<form id=\"{f}\" method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"{kind}\"><input type=\"hidden\" name=\"id\" value=\"{}\"></form>",
            esc(id)
        ));
        let role_cell = match role {
            Some(admin) => format!("<td>{}</td>", role_select(&st, admin, &f)),
            None => format!("<td class=\"muted\">{}</td>", esc(&st.t("web.key"))),
        };
        // Clé : « Nouveau lien » en plus (révoque l'ancien).
        let renew = if kind == "key" { format!("<button class=\"alt\" form=\"{f}\" name=\"action\" value=\"renew\">{}</button> ", esc(&st.t("web.new_link"))) } else { String::new() };
        let cells: String = share_names.iter().map(|s| format!("<td>{}</td>", right_select(&st, &format!("r:{s}"), rights.get(*s).copied().unwrap_or_default(), &f))).collect();
        format!(
            "<tr><td>{label}</td>{role_cell}{cells}<td><button form=\"{f}\" name=\"action\" value=\"save\">{}</button> {renew}<button class=\"alt\" form=\"{f}\" name=\"action\" value=\"remove\">{}</button></td></tr>",
            esc(&st.t("web.save")),
            esc(&st.t("web.remove"))
        )
    };
    let mut rows = String::new();
    for a in &cfg.accounts {
        rows.push_str(&row("account", &a.user, esc(&a.user), Some(a.admin), &a.rights));
    }
    for k in &cfg.keys {
        // Lien de connexion visible et sélectionnable (à recopier pour la personne).
        let link = if k.key.is_empty() {
            format!("<br><span class=\"muted\">{}</span>", esc(&st.t("web.key_no_link")))
        } else {
            format!("<br><input readonly size=\"40\" aria-label=\"{}\" value=\"{}\">", esc(&st.t("web.key_link")), esc(&auth::connection_link(&base, &k.key)))
        };
        rows.push_str(&row("key", &k.label, format!("{}{link}", esc(&k.label)), None, &k.rights));
    }

    // Partages : ceux du bureau ne se gèrent que dans l'application ; ceux créés ici se retirent ici.
    let mut share_rows = String::new();
    for s in &cfg.shares {
        let origin = if s.via_web { st.t("web.share_from_web") } else { st.t("web.share_from_app") };
        let remove = if s.via_web {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"share\"><input type=\"hidden\" name=\"action\" value=\"remove\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"alt\">{}</button></form>",
                esc(&s.name),
                esc(&st.t("web.remove"))
            )
        } else {
            String::new()
        };
        share_rows.push_str(&format!(
            "<tr><td>{}</td><td class=\"muted\">{}</td><td class=\"muted\">{}</td><td>{remove}</td></tr>",
            esc(&s.name),
            esc(&origin),
            if s.read_only { esc(&st.t("web.read_only")) } else { String::new() }
        ));
    }
    // Sources proposées : un nom par dossier distinct (jamais le chemin).
    let mut seen = Vec::new();
    let mut options = String::new();
    for s in cfg.shares.iter().filter(|s| !s.is_collection()) {
        if !seen.contains(&&s.path) {
            seen.push(&s.path);
            options.push_str(&format!("<option value=\"{0}\">{0}</option>", esc(&s.name)));
        }
    }
    let create_share = if options.is_empty() {
        format!("<p class=\"muted\">{}</p>", esc(&st.t("web.share_no_source")))
    } else {
        format!(
            "<form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"share\"><input type=\"hidden\" name=\"action\" value=\"create\">\
             <b>{}</b><p class=\"muted\">{}</p><select name=\"source\">{options}</select> <input name=\"id\" placeholder=\"{}\" required pattern=\"[A-Za-z0-9._-]+\" maxlength=\"64\"> \
             <label><input type=\"checkbox\" name=\"read_only\" value=\"1\"> {}</label> <button>{}</button></form>",
            esc(&st.t("web.share_create")),
            esc(&st.t("web.share_create_help")),
            esc(&st.t("web.share_name")),
            esc(&st.t("web.read_only")),
            esc(&st.t("web.add"))
        )
    };
    let account_options: String = cfg.accounts.iter().map(|a| format!("<option value=\"{0}\">{0}</option>", esc(&a.user))).collect();
    let body = format!(
        "<div class=\"top\"><div><h1>{adm}</h1><div class=\"muted\">{intro}</div></div><a href=\"/\">{back}</a></div>{flash}\
         <div class=\"card\"><table><tr><th></th><th>{role}</th>{head}<th></th></tr>{rows}</table>{forms}</div>\
         <div class=\"card\"><form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"account\"><input type=\"hidden\" name=\"action\" value=\"add\">\
         <b>{add_acc}</b><br><input name=\"id\" placeholder=\"{user}\" required maxlength=\"64\"> <input type=\"password\" name=\"password\" placeholder=\"{pw}\" minlength=\"{min}\" autocomplete=\"new-password\" required> \
         <select name=\"role\"><option value=\"user\">{ru}</option><option value=\"admin\">{ra}</option></select> <button>{add}</button></form></div>\
         <div class=\"card\"><form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"account\"><input type=\"hidden\" name=\"action\" value=\"password\">\
         <b>{chg}</b><br><select name=\"id\">{account_options}</select> <input type=\"password\" name=\"password\" placeholder=\"{pw}\" minlength=\"{min}\" autocomplete=\"new-password\" required> <button>{chg_btn}</button></form></div>\
         <div class=\"card\"><form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"key\"><input type=\"hidden\" name=\"action\" value=\"add\">\
         <b>{add_key}</b><br><input name=\"id\" placeholder=\"{key_label}\" required maxlength=\"64\"> <button>{add}</button></form><p class=\"muted\">{key_help}</p></div>\
         <h2>{shares}</h2><div class=\"card\"><table>{share_rows}</table></div><div class=\"card\">{create_share}</div>\
         <h2>{server}</h2><div class=\"card\"><p class=\"muted\">{server_help}</p>\
         <form class=\"inline\" method=\"post\" action=\"/admin/server\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"action\" value=\"restart\"><button class=\"alt\">{restart}</button></form> \
         <form class=\"inline\" method=\"post\" action=\"/admin/server\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"action\" value=\"stop\"><button class=\"alt\">{stop}</button></form></div>",
        adm = esc(&st.t("web.admin")),
        intro = esc(&st.t("web.admin_intro")),
        back = esc(&st.t("web.back")),
        flash = q.m.as_deref().map(|c| flash(&st, c)).unwrap_or_default(),
        role = esc(&st.t("web.role")),
        add_acc = esc(&st.t("web.add_account")),
        user = esc(&st.t("web.user")),
        pw = esc(&st.t("web.password")),
        min = auth::MIN_PASSWORD,
        ru = esc(&st.t("web.role_user")),
        ra = esc(&st.t("web.role_admin")),
        add = esc(&st.t("web.add")),
        chg = esc(&st.t("web.change_password")),
        chg_btn = esc(&st.t("web.save")),
        add_key = esc(&st.t("web.add_key")),
        key_label = esc(&st.t("web.key_label")),
        key_help = esc(&st.t("web.key_help")),
        shares = esc(&st.t("web.shares")),
        server = esc(&st.t("web.server")),
        server_help = esc(&st.t("web.server_help")),
        restart = esc(&st.t("web.server_restart")),
        stop = esc(&st.t("web.server_stop")),
    );
    page(&st, &st.t("web.admin"), &body).into_response()
}

async fn admin_post(State(st): St, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let (w, session) = match admin_only(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if form.get("csrf").map(String::as_str) != Some(csrf(&session).as_str()) {
        log::warn!("Administration web : jeton CSRF invalide pour {}", w.display());
        return forbidden(&st);
    }
    let result = {
        let Ok(mut cfg) = st.cfg.write() else { return forbidden(&st) };
        let r = apply(&mut cfg, w.display(), &form);
        if r.is_ok() {
            if let Err(e) = cfg.save(&st.data_dir) {
                log::error!("Configuration non enregistrée : {e}");
            }
        }
        r
    };
    match result {
        Ok(applied) => {
            log::info!("Administration web par {} : {}", w.display(), applied.audit);
            // Compte touché : prévenu (cloche) ; compte supprimé : son espace compte aussi.
            let get = |k: &str| form.get(k).map(String::as_str).unwrap_or("");
            let (kind, action, id) = (get("kind"), get("action"), get("id").trim());
            if kind == "account" && !id.is_empty() && id != w.display() {
                match action {
                    "save" => super::account::notify(&st, id, "admin", &st.t("notify.rights").replace("{who}", w.display()), "/"),
                    "password" => super::account::notify(&st, id, "admin", &st.t("notify.password").replace("{who}", w.display()), "/account"),
                    "remove" => super::account::account_removed(&st, id),
                    _ => {}
                }
            }
            if let Some(key) = applied.new_key {
                let body = format!(
                    "<h1>{}</h1><div class=\"card\"><p>{}</p><p><input readonly size=\"60\" value=\"{}\"></p></div><p><a href=\"/admin\">{}</a></p>",
                    esc(&st.t("web.key_created")),
                    esc(&st.t("web.key_once")),
                    esc(&auth::connection_link(&link_base(&st, &headers), &key)),
                    esc(&st.t("web.back"))
                );
                return page(&st, &st.t("web.key_created"), &body).into_response();
            }
            Redirect::to("/admin?m=ok").into_response()
        }
        Err(e) => {
            log::warn!("Administration web par {} : refusée ({})", w.display(), e.code());
            Redirect::to(&format!("/admin?m={}", e.code())).into_response()
        }
    }
}

/// Arrêt / redémarrage du serveur : une première requête affiche la confirmation, seule une
/// seconde requête (champ `confirmed`) dépose la demande, toujours avec le jeton CSRF.
async fn server_action(State(st): St, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let (w, session) = match admin_only(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let token = csrf(&session);
    if form.get("csrf").map(String::as_str) != Some(token.as_str()) {
        log::warn!("Administration web : jeton CSRF invalide pour {}", w.display());
        return forbidden(&st);
    }
    let (action, req) = match form.get("action").map(String::as_str) {
        Some("restart") => ("restart", ControlRequest::Restart),
        Some("stop") => ("stop", ControlRequest::Stop),
        _ => return forbidden(&st),
    };
    if form.get("confirmed").map(String::as_str) != Some("1") {
        let (title, text) = if req == ControlRequest::Restart {
            (st.t("web.server_restart"), st.t("web.server_restart_confirm"))
        } else {
            (st.t("web.server_stop"), st.t("web.server_stop_confirm"))
        };
        let body = format!(
            "<h1>{t}</h1><div class=\"card\"><p>{}</p><form class=\"inline\" method=\"post\" action=\"/admin/server\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"action\" value=\"{action}\"><input type=\"hidden\" name=\"confirmed\" value=\"1\"><button>{t}</button></form> <a class=\"btn\" href=\"/admin\">{}</a></div>",
            esc(&text),
            esc(&st.t("web.cancel")),
            t = esc(&title)
        );
        return page(&st, &title, &body).into_response();
    }
    log::info!("Administration web par {} : {} du serveur demandé", w.display(), action);
    st.control.request(req);
    let (title, text) = if req == ControlRequest::Restart {
        (st.t("web.server_restart"), st.t("web.server_restarting"))
    } else {
        (st.t("web.server_stop"), st.t("web.server_stopping"))
    };
    // Après un redémarrage, la page se recharge d'elle-même (les sessions sont à refaire).
    let refresh = if req == ControlRequest::Restart { "<meta http-equiv=\"refresh\" content=\"8;url=/\">" } else { "" };
    let body = format!("{refresh}<h1>{}</h1><div class=\"card\"><p>{}</p></div>", esc(&title), esc(&text));
    page(&st, &title, &body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn base() -> Config {
        let hash = auth::hash_password("motdepasse-admin").unwrap();
        Config {
            shares: vec![
                Share::folder("docs".into(), "C:/docs".into()),
                Share::collection("lot".into(), vec!["C:/x/a.txt".into()]),
            ],
            accounts: vec![
                Account { user: "root".into(), password_hash: hash.clone(), admin: true, rights: Default::default() },
                Account { user: "anna".into(), password_hash: hash, admin: false, rights: Default::default() },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn accounts_are_added_with_a_role_and_checked() {
        let mut cfg = base();
        let add = |cfg: &mut Config, id: &str, pw: &str, role: &str| apply(cfg, "root", &form(&[("kind", "account"), ("action", "add"), ("id", id), ("password", pw), ("role", role)]));
        assert!(add(&mut cfg, "bob", "un-bon-mot-de-passe", "admin").is_ok());
        assert!(cfg.accounts.iter().any(|a| a.user == "bob" && a.admin));
        assert!(add(&mut cfg, "carl", "un-bon-mot-de-passe", "user").is_ok());
        assert!(!cfg.accounts.iter().find(|a| a.user == "carl").unwrap().admin);
        assert_eq!(add(&mut cfg, "bob", "un-bon-mot-de-passe", "user"), Err(AdminError::Exists));
        assert_eq!(add(&mut cfg, "dan", "court", "user"), Err(AdminError::Password));
        assert_eq!(add(&mut cfg, "key", "un-bon-mot-de-passe", "user"), Err(AdminError::Invalid), "identifiant WebDAV réservé");
        assert_eq!(add(&mut cfg, "", "un-bon-mot-de-passe", "user"), Err(AdminError::Invalid));
        assert_eq!(cfg.accounts.len(), 4);
        // Le mot de passe n'est jamais stocké en clair.
        assert!(cfg.accounts.iter().all(|a| a.password_hash.starts_with("$argon2id$")));
    }

    #[test]
    fn role_and_rights_change_with_safeguards() {
        let mut cfg = base();
        let save = |cfg: &mut Config, actor: &str, id: &str, role: &str, docs: &str| apply(cfg, actor, &form(&[("kind", "account"), ("action", "save"), ("id", id), ("role", role), ("r:docs", docs), ("r:lot", "ReadWrite")]));
        assert!(save(&mut cfg, "root", "anna", "admin", "ReadWrite").is_ok());
        let anna = cfg.accounts.iter().find(|a| a.user == "anna").unwrap();
        assert!(anna.admin && anna.rights["docs"] == Right::ReadWrite);
        // On ne se rétrograde pas soi-même ; l'autre administrateur peut le faire.
        assert_eq!(save(&mut cfg, "root", "root", "user", "Read"), Err(AdminError::OwnAccount));
        assert!(cfg.accounts.iter().find(|a| a.user == "root").unwrap().admin);
        assert!(save(&mut cfg, "anna", "root", "user", "Read").is_ok());
        // Dernier administrateur : jamais rétrogradé ni supprimé.
        assert_eq!(save(&mut cfg, "anna", "anna", "user", "Read"), Err(AdminError::OwnAccount));
        assert_eq!(save(&mut cfg, "ghost", "anna", "user", "Read"), Err(AdminError::LastAdmin));
        assert!(cfg.accounts.iter().find(|a| a.user == "anna").unwrap().admin);
        assert_eq!(save(&mut cfg, "anna", "inconnu", "user", "Read"), Err(AdminError::Invalid));
        // Valeur de droit inconnue : aucun accès (jamais plus que demandé).
        assert!(save(&mut cfg, "anna", "root", "user", "Root").is_ok());
        assert_eq!(cfg.accounts.iter().find(|a| a.user == "root").unwrap().rights["docs"], Right::None);
    }

    #[test]
    fn accounts_are_removed_but_not_yourself_nor_the_last_admin() {
        let mut cfg = base();
        let rm = |cfg: &mut Config, actor: &str, id: &str| apply(cfg, actor, &form(&[("kind", "account"), ("action", "remove"), ("id", id)]));
        assert_eq!(rm(&mut cfg, "root", "root"), Err(AdminError::OwnAccount));
        assert_eq!(rm(&mut cfg, "root", "inconnu"), Err(AdminError::Invalid));
        assert!(rm(&mut cfg, "root", "anna").is_ok());
        // Retrait du dernier administrateur par un acteur extérieur : refusé.
        assert_eq!(rm(&mut cfg, "ghost", "root"), Err(AdminError::LastAdmin));
        assert_eq!(cfg.accounts.len(), 1);
    }

    #[test]
    fn password_change_needs_a_long_password() {
        let mut cfg = base();
        let old = cfg.accounts[1].password_hash.clone();
        assert_eq!(apply(&mut cfg, "root", &form(&[("kind", "account"), ("action", "password"), ("id", "anna"), ("password", "court")])), Err(AdminError::Password));
        assert_eq!(cfg.accounts[1].password_hash, old);
        assert!(apply(&mut cfg, "root", &form(&[("kind", "account"), ("action", "password"), ("id", "anna"), ("password", "nouveau-mot-de-passe")])).is_ok());
        assert!(auth::login_password(&cfg, "anna", "nouveau-mot-de-passe").is_some());
        assert!(auth::login_password(&cfg, "anna", "motdepasse-admin").is_none());
    }

    #[test]
    fn keys_are_created_once_and_never_logged() {
        let mut cfg = base();
        let a = apply(&mut cfg, "root", &form(&[("kind", "key"), ("action", "add"), ("id", "tablette")])).unwrap();
        let key = a.new_key.expect("clé montrée une fois");
        assert!(!a.audit.contains(&key));
        assert!(auth::login_key(&cfg, &key).is_some());
        assert_eq!(cfg.keys[0].key, key, "clé conservée pour revoir le lien");
        // Nouveau lien : l'ancien ne marche plus.
        let renewed = apply(&mut cfg, "root", &form(&[("kind", "key"), ("action", "renew"), ("id", "tablette")])).unwrap().new_key.unwrap();
        assert!(auth::login_key(&cfg, &key).is_none());
        assert!(auth::login_key(&cfg, &renewed).is_some());
        assert_eq!(apply(&mut cfg, "root", &form(&[("kind", "key"), ("action", "renew"), ("id", "inconnue")])), Err(AdminError::Invalid));
        let key = renewed;
        assert_eq!(apply(&mut cfg, "root", &form(&[("kind", "key"), ("action", "add"), ("id", "tablette")])), Err(AdminError::Exists));
        assert!(apply(&mut cfg, "root", &form(&[("kind", "key"), ("action", "remove"), ("id", "tablette")])).is_ok());
        assert!(auth::login_key(&cfg, &key).is_none());
    }

    #[test]
    fn shares_come_only_from_existing_desktop_folders() {
        let mut cfg = base();
        let create = |cfg: &mut Config, source: &str, id: &str, ro: &str| apply(cfg, "root", &form(&[("kind", "share"), ("action", "create"), ("source", source), ("id", id), ("read_only", ro)]));
        assert!(create(&mut cfg, "docs", "docs-lecture", "1").is_ok());
        let s = cfg.share("docs-lecture").unwrap();
        assert_eq!(s.path, std::path::PathBuf::from("C:/docs"));
        assert!(s.read_only && s.via_web);
        // Droits : un nouveau partage n'est accordé à personne.
        assert!(cfg.accounts.iter().all(|a| !cfg.effective(&a.rights, "docs-lecture").can_read()));
        // Aucun chemin accepté : la source est un nom de partage, rien d'autre.
        for bad_source in ["C:/Windows", "../..", "/etc", "inconnu", "lot", ""] {
            assert_eq!(create(&mut cfg, bad_source, "autre", ""), Err(AdminError::Invalid), "{bad_source}");
        }
        let n = cfg.shares.len();
        // Le champ « path » éventuel est ignoré.
        let f = form(&[("kind", "share"), ("action", "create"), ("source", "docs"), ("id", "copie"), ("path", "C:/Windows")]);
        assert!(apply(&mut cfg, "root", &f).is_ok());
        assert_eq!(cfg.share("copie").unwrap().path, std::path::PathBuf::from("C:/docs"));
        assert_eq!(cfg.shares.len(), n + 1);
        // Noms invalides ou déjà pris.
        assert_eq!(create(&mut cfg, "docs", "docs", ""), Err(AdminError::Exists));
        assert_eq!(create(&mut cfg, "docs", "../x", ""), Err(AdminError::Invalid));
        assert_eq!(create(&mut cfg, "docs", "a b", ""), Err(AdminError::Invalid));
        // Un partage en lecture seule reste en lecture seule dans son alias.
        cfg.shares[0].read_only = true;
        assert!(create(&mut cfg, "docs", "alias-ro", "").is_ok());
        assert!(cfg.share("alias-ro").unwrap().read_only);
    }

    #[test]
    fn only_web_shares_are_removed_from_the_web_and_their_rights_go_too() {
        let mut cfg = base();
        apply(&mut cfg, "root", &form(&[("kind", "share"), ("action", "create"), ("source", "docs"), ("id", "extra")])).unwrap();
        cfg.accounts[1].rights.insert("extra".into(), Right::ReadWrite);
        cfg.accounts[1].rights.insert("docs".into(), Right::Read);
        let rm = |cfg: &mut Config, id: &str| apply(cfg, "root", &form(&[("kind", "share"), ("action", "remove"), ("id", id)]));
        assert_eq!(rm(&mut cfg, "docs"), Err(AdminError::Invalid), "partage du bureau");
        assert!(cfg.share("docs").is_some());
        assert!(rm(&mut cfg, "extra").is_ok());
        assert!(cfg.share("extra").is_none());
        // Un partage recréé sous le même nom ne retrouve pas les anciens droits.
        assert!(!cfg.accounts[1].rights.contains_key("extra"));
        assert_eq!(cfg.accounts[1].rights["docs"], Right::Read);
    }

    #[test]
    fn unknown_actions_change_nothing() {
        let mut cfg = base();
        let before = cfg.clone();
        for f in [form(&[("kind", "serveur"), ("action", "add")]), form(&[("kind", "account"), ("action", "promote"), ("id", "anna")]), form(&[])] {
            assert_eq!(apply(&mut cfg, "root", &f), Err(AdminError::Invalid));
        }
        assert_eq!(cfg, before);
    }
}
