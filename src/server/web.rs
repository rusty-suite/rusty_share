//! Pages web (connexion, navigation, téléchargement, envoi, administration) et WebDAV.
//!
//! Sécurité :
//! - fichiers servis en téléchargement (`attachment` + `nosniff`) : un fichier HTML
//!   partagé ne peut pas s'exécuter sur l'origine du serveur. Seule exception, la route
//!   d'aperçu `/raw/` (types de contenu d'une liste blanche, `sandbox`, `nosniff`) ;
//! - aucun script en ligne : le seul JavaScript est `/static/app.js` (`script-src 'self'`) ;
//! - formulaires et requêtes de modification protégés par un jeton CSRF lié à la session
//!   (champ de formulaire, ou en-tête `X-CSRF-Token` pour les routes `/api/`) ;
//! - cookie de session HttpOnly, SameSite=Strict, Secure en HTTPS ;
//! - droits relus dans la configuration à chaque requête ;
//! - blocage temporaire d'une adresse après trop d'échecs de connexion.

use crate::auth::{self, Sessions, Who};
use crate::config::{valid_share_name, Config, Right};
use super::control::Control;
use super::files;
use super::journal::{Journal, Undo};
use super::trash::{self, Trash};
use crate::paths::{resolve, PathError};
use axum::body::Body;
use axum::extract::{ConnectInfo, Multipart, Path as UrlPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{any, get, post};
use axum::{Form, Router};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const COOKIE: &str = "rs_session";
/// Identifiants WebDAV validés gardés en mémoire (Argon2 est volontairement lent et
/// l'Explorateur Windows envoie des dizaines de requêtes par dossier).
const DAV_CACHE: Duration = Duration::from_secs(600);

pub struct AppState {
    pub cfg: Arc<RwLock<Config>>,
    pub data_dir: PathBuf,
    pub https: bool,
    pub sessions: Sessions,
    dav_cache: Mutex<HashMap<String, (Who, Instant)>>,
    /// Textes de l'interface web (langue de l'application).
    pub texts: crate::lang::Lang,
    /// Journal d'annulation (Ctrl+Z), par session.
    pub journal: Journal,
    /// Corbeille interne (suppressions annulables).
    pub trash: Trash,
    /// Demandes d'arrêt / redémarrage venues de la page d'administration.
    pub control: Arc<Control>,
    /// Dernière purge de la corbeille (secondes Unix) : au plus une par heure.
    last_purge: std::sync::atomic::AtomicU64,
    /// Empreinte du certificat HTTPS (lien de l'assistant de licences).
    pub fingerprint: Option<String>,
    /// File d'attente des licences partagées de ce serveur.
    pub licenses: Arc<crate::licenses::Broker>,
    /// Empreintes SHA-256 des bibliothèques ISO (calculées en arrière-plan).
    pub iso_sums: Arc<super::iso::Sums>,
    /// Espace compte : profils (e-mail, image, double authentification, réglages) et
    /// notifications (voir `account`).
    pub profiles: RwLock<rusty_server::profile::Profiles>,
    pub notes: Mutex<rusty_server::notify::Notifications>,
    /// Connexions en attente du code de double authentification : jeton → (session, heure).
    pub pending_logins: Mutex<HashMap<String, (Who, u64)>>,
}

impl AppState {
    pub fn new(cfg: Arc<RwLock<Config>>, data_dir: PathBuf, https: bool, texts: crate::lang::Lang, control: Arc<Control>) -> Self {
        let trash = Trash::new(&data_dir);
        let st = Self {
            cfg,
            data_dir: data_dir.clone(),
            https,
            sessions: Sessions::default(),
            dav_cache: Mutex::new(HashMap::new()),
            texts,
            journal: Journal::default(),
            trash,
            control,
            last_purge: std::sync::atomic::AtomicU64::new(0),
            fingerprint: None,
            licenses: Default::default(),
            iso_sums: super::iso::Sums::new(&data_dir),
            profiles: RwLock::new(rusty_server::profile::Profiles::load(&data_dir)),
            notes: Mutex::new(rusty_server::notify::Notifications::load(&data_dir)),
            pending_logins: Mutex::new(HashMap::new()),
        };
        st.purge_trash();
        st
    }
    /// Purge la corbeille selon le réglage (au démarrage, puis au plus une fois par heure).
    pub(super) fn purge_trash(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let now = trash::now_secs();
        if now.saturating_sub(self.last_purge.load(Relaxed)) < 3600 {
            return;
        }
        self.last_purge.store(now, Relaxed);
        let n = self.trash.purge(self.config().web.trash_days, now);
        if n > 0 {
            log::info!("Corbeille : {n} élément(s) purgé(s)");
        }
    }
    pub(super) fn t(&self, key: &str) -> String {
        self.texts.t(key)
    }
    pub(super) fn tf(&self, key: &str, args: &[(&str, &str)]) -> String {
        self.texts.tf(key, args)
    }
    pub(super) fn config(&self) -> Config {
        self.cfg.read().map(|c| c.clone()).unwrap_or_default()
    }
}

pub(super) type St = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/login", post(login))
        .route("/login/code", post(super::account::login_code))
        .route("/account", get(super::account::account_page).post(super::account::account_form))
        .route("/account/avatar", post(super::account::avatar_upload))
        .route("/account/avatar/{name}", get(super::account::avatar))
        .route("/api/notifications", get(super::account::api_notifications))
        .route("/api/notifications/read", post(super::account::api_notifications_read))
        .route("/static/bell.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], rusty_server::notify::BELL_JS) }))
        .route("/static/avatar.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], rusty_server::profile::AVATAR_JS) }))
        .route("/logout", post(logout))
        .route("/key/{key}", get(key_login))
        // Chaque adresse existe avec et sans barre finale : un joker vide ne correspond
        // à aucune route, et les clients WebDAV demandent toujours « /partage/ ».
        .route("/iso", get(iso_page))
        .route("/iso/SHA256SUMS", get(iso_sums_file))
        .route("/iso/file/{*path}", get(iso_file))
        .route("/files/{share}", get(browse_root))
        .route("/files/{share}/", get(browse_root))
        .route("/files/{share}/{*path}", get(browse))
        .route("/upload/{share}", post(upload_root))
        .route("/upload/{share}/", post(upload_root))
        .route("/upload/{share}/{*path}", post(upload))
        .route("/op/{share}", post(op_root))
        .route("/op/{share}/", post(op_root))
        .route("/op/{share}/{*path}", post(op))
        .merge(super::admin::routes())
        .merge(super::api::routes())
        .merge(super::licenses::routes())
        .route("/dav/{share}", any(dav))
        .route("/dav/{share}/", any(dav))
        .route("/dav/{share}/{*path}", any(dav))
        .with_state(state)
        .layer(axum::middleware::map_response(security_headers))
        .layer(axum::extract::DefaultBodyLimit::disable())
}

/// Politique de sécurité des pages : rien n'est chargé hors du serveur, aucun script en
/// ligne (le seul script est `/static/app.js`), aucune page ne peut être encadrée par un autre site.
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; media-src 'self'; \
connect-src 'self'; frame-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    // Valeurs par défaut : une route (l'aperçu `/raw/`) peut imposer les siennes.
    h.entry("x-frame-options").or_insert(HeaderValue::from_static("DENY"));
    h.entry("content-security-policy").or_insert(HeaderValue::from_static(PAGE_CSP));
    res
}

// ─── Utilitaires HTML ─────────────────────────────────────────────────────────

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Encodage d'un segment d'adresse (noms de fichiers avec espaces, accents…).
pub(super) fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub(super) fn enc_path(parts: &[&str]) -> String {
    parts.iter().filter(|p| !p.is_empty()).map(|p| enc(p)).collect::<Vec<_>>().join("/")
}

/// Mise en page commune, couleurs de la charte Rusty Suite.
pub(super) fn page(st: &AppState, title: &str, body: &str) -> Html<String> {
    page_with(st, title, body, "", false)
}

/// Variante avec attributs de `<body>` (données pour le script) et script de la vue fichiers.
pub(super) fn page_with(st: &AppState, title: &str, body: &str, body_attrs: &str, script: bool) -> Html<String> {
    page_full(st, title, body, body_attrs, script, "")
}

/// Couleur du halo du logo dans l'animation d'ouverture (teinte du logo de Rusty Share).
const SPLASH_GLOW: &str = "rgba(56, 189, 248, .35)";

/// Animation d'ouverture (charte, `rusty_server::splash`) : montrée à la première visite de
/// ce navigateur ; renvoie le bloc HTML et le cookie qui s'en souvient.
fn splash_for(st: &AppState, headers: &HeaderMap) -> Option<(String, HeaderValue)> {
    use rusty_server::splash;
    let name = splash::cookie_name("rshare");
    let cookies: Vec<&str> = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).collect();
    if cookies.iter().any(|c| !splash::first_visit(Some(c), &name)) {
        return None;
    }
    let cookie = HeaderValue::from_str(&splash::seen_cookie(&name, st.https)).ok()?;
    Some((splash::html_with_glow("/static/logo.svg", "Rusty Share", SPLASH_GLOW), cookie))
}

/// Style de l'animation (kit), sur le fond des pages de Rusty Share.
fn splash_style() -> String {
    format!(".rs-splash{{--splash-bg:#0B1120}}
{}", rusty_server::splash::CSS)
}

/// Page avec, si besoin, l'animation d'ouverture et son cookie.
fn page_splash(st: &AppState, headers: &HeaderMap, title: &str, body: &str) -> Response {
    match splash_for(st, headers) {
        Some((html, cookie)) => {
            let mut res = page_full(st, title, body, "", false, &html).into_response();
            res.headers_mut().append(header::SET_COOKIE, cookie);
            res
        }
        None => page(st, title, body).into_response(),
    }
}

/// Mise en page complète : `splash` est le bloc de l'animation d'ouverture (ou vide).
fn page_full(st: &AppState, title: &str, body: &str, body_attrs: &str, script: bool, splash: &str) -> Html<String> {
    let script = if script { "<script src=\"/static/app.js\" defer></script>" } else { "" };
    Html(format!(
        r#"<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - Rusty Share</title>{script}<style>
body{{margin:0;background:#0B1120;color:#F1F5F9;font:15px/1.5 Inter,"Segoe UI",Arial,sans-serif}}
main{{max-width:960px;margin:0 auto;padding:24px 16px}}a{{color:#2DD4BF}}h1{{font-size:22px;margin:0 0 4px}}
.card{{background:#111827;border:1px solid #263042;border-radius:10px;padding:16px;margin:16px 0}}
.muted{{color:#A3AEBF;font-size:13px}}table{{width:100%;border-collapse:collapse}}td,th{{padding:6px 8px;border-bottom:1px solid #263042;text-align:left}}
input,select,button{{font:inherit;color:#F1F5F9;background:#0F172A;border:1px solid #3B4A63;border-radius:6px;padding:6px 10px}}
button{{background:#F97316;color:#111827;border:0;font-weight:600;cursor:pointer}}button.alt{{background:#1A2333;color:#F1F5F9;border:1px solid #3B4A63}}
form.inline{{display:inline}}.top{{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}}
.err{{color:#FCA5A5}}button:disabled{{opacity:.45;cursor:default}}a.btn{{display:inline-block;text-decoration:none;font-weight:600;background:#1A2333;color:#F1F5F9;border:1px solid #3B4A63;border-radius:6px;padding:6px 10px}}
.bar{{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:8px 0}}tr.sel td{{background:#1A2333}}tr[data-path]{{cursor:default}}
.drop-on{{outline:2px dashed #2DD4BF;outline-offset:-2px}}.up{{display:flex;gap:8px;align-items:center;margin-top:6px}}progress{{width:160px}}
pre.txt{{white-space:pre-wrap;word-break:break-word;background:#0F172A;border:1px solid #263042;border-radius:8px;padding:12px;overflow:auto}}
.md{{line-height:1.6}}.md pre,.md code{{background:#0F172A;border-radius:4px;padding:2px 4px}}.md img{{max-width:100%}}.md table{{width:auto}}.md blockquote{{border-left:3px solid #3B4A63;margin:0;padding-left:12px;color:#A3AEBF}}
img.pv,video.pv{{max-width:100%;max-height:75vh}}audio.pv{{width:100%}}iframe.pv{{width:100%;height:78vh;border:0;background:#fff}}
{bell_css}
.account-link{{display:inline-flex;align-items:center;gap:6px;color:#F1F5F9;text-decoration:none}}.avatar{{width:26px;height:26px;border-radius:999px;object-fit:cover;border:1px solid #3B4A63;vertical-align:middle}}.avatar.big{{width:72px;height:72px}}.qr{{display:inline-block;background:#fff;padding:8px;border-radius:8px;line-height:0}}.qr svg{{width:180px;height:180px}}
{splash_css}
</style>{bell_js}</head><body{body_attrs}>{splash}<main>{body}</main></body></html>"#,
        lang = esc(&st.texts.code().to_lowercase()),
        title = esc(title),
        body = body,
        splash_css = if splash.is_empty() { String::new() } else { splash_style() },
        bell_css = format!("{}
{}", rusty_server::notify::BELL_CSS, rusty_server::profile::AVATAR_CSS),
        bell_js = if body.contains("rs-bell") { "<script src=\"/static/bell.js\" defer></script>" } else { "" },
    ))
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
}

pub(super) fn who(st: &AppState, headers: &HeaderMap) -> Option<(Who, String)> {
    let token = cookie_token(headers)?;
    st.sessions.get(&token).map(|w| (w, token))
}

/// Jeton CSRF d'une session : dérivé du jeton de session, invisible pour un autre site.
pub(super) fn csrf(session: &str) -> String {
    hex::encode(&Sha256::digest(format!("csrf:{session}").as_bytes())[..16])
}

fn set_cookie(st: &AppState, token: &str) -> HeaderValue {
    let secure = if st.https { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}")).unwrap_or(HeaderValue::from_static(""))
}

pub(super) fn forbidden(st: &AppState) -> Response {
    (StatusCode::FORBIDDEN, page(st, &st.t("web.forbidden"), &format!("<h1>{}</h1><p><a href=\"/\">{}</a></p>", esc(&st.t("web.forbidden")), esc(&st.t("web.back"))))).into_response()
}

pub(super) fn not_found(st: &AppState) -> Response {
    (StatusCode::NOT_FOUND, page(st, &st.t("web.not_found"), &format!("<h1>{}</h1><p><a href=\"/\">{}</a></p>", esc(&st.t("web.not_found")), esc(&st.t("web.back"))))).into_response()
}

// ─── Connexion ────────────────────────────────────────────────────────────────

async fn home(State(st): St, headers: HeaderMap) -> Response {
    let Some((w, session)) = who(&st, &headers) else { return login_page_splash(&st, &headers) };
    let cfg = st.config();
    let rights = auth::rights_of(&cfg, &w).cloned().unwrap_or_default();
    let mut rows = String::new();
    for s in &cfg.shares {
        let r = cfg.effective(&rights, &s.name);
        if r.can_read() {
            rows.push_str(&format!(
                "<tr><td><a href=\"/files/{}/\">{}</a></td><td class=\"muted\">{}</td></tr>",
                enc(&s.name),
                esc(&s.name),
                esc(&st.t(r.key()))
            ));
        }
    }
    if rows.is_empty() {
        rows = format!("<tr><td class=\"muted\">{}</td></tr>", esc(&st.t("web.no_share")));
    }
    let mut admin = if auth::is_admin_now(&cfg, &w) { format!("<a href=\"/admin\">{}</a> ", esc(&st.t("web.admin"))) } else { String::new() };
    // Licences partagées accessibles à ce compte : lien vers leur page.
    if matches!(&w, Who::User { name, .. } if cfg.licenses.iter().any(|l| l.allows(name))) {
        admin.insert_str(0, &format!("<a href=\"/licenses\">{}</a> ", esc(&st.t("licenses.title"))));
    }
    let iso = iso_link(&st, &cfg);
    if let Who::User { name, .. } = &w {
        admin.insert_str(0, &super::account::bar_html(&st, name, &session));
    }
    let body = format!(
        "<div class=\"top\"><div><h1>Rusty Share</h1><div class=\"muted\">{} {}</div></div><div>{admin}<form class=\"inline\" method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button class=\"alt\">{}</button></form></div></div>\
         <div class=\"card\"><table>{rows}</table></div>{iso}<p class=\"muted\">{}</p>",
        esc(&st.t("web.signed_in_as")),
        esc(w.display()),
        csrf(&session),
        esc(&st.t("web.logout")),
        esc(&st.t("web.dav_hint"))
    );
    page_splash(&st, &headers, "Rusty Share", &body)
}

/// Lien vers la bibliothèque ISO (bloc à part des partages de documents), si elle est active.
fn iso_link(st: &AppState, cfg: &Config) -> String {
    if !cfg.iso.enabled {
        return String::new();
    }
    format!(
        "<h2>{}</h2><div class=\"card\"><a href=\"/iso\">{}</a> <span class=\"muted\">{}</span></div>",
        esc(&st.t("iso.library")),
        esc(&st.t("iso.open_library")),
        esc(&st.t("iso.web_hint")),
    )
}

/// Page de connexion d'une première visite : avec l'animation d'ouverture.
fn login_page_splash(st: &AppState, headers: &HeaderMap) -> Response {
    let Some((html, cookie)) = splash_for(st, headers) else { return login_page(st, None).into_response() };
    let page = login_page(st, None).0.replacen("<main>", &format!("{html}<main>"), 1).replacen("</style>", &format!("{}</style>", splash_style()), 1);
    let mut res = Html(page).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    res
}

fn login_page(st: &AppState, error: Option<&str>) -> Html<String> {
    let err = error.map(|e| format!("<p class=\"err\">{}</p>", esc(e))).unwrap_or_default();
    page(
        st,
        &st.t("web.login"),
        &format!(
            "<h1>Rusty Share</h1><div class=\"card\"><form method=\"post\" action=\"/login\">{err}\
             <p><label>{}<br><input name=\"user\" autocomplete=\"username\" required></label></p>\
             <p><label>{}<br><input type=\"password\" name=\"password\" autocomplete=\"current-password\" required></label></p>\
             <button>{}</button></form></div><p class=\"muted\">{}</p>",
            esc(&st.t("web.user")),
            esc(&st.t("web.password")),
            esc(&st.t("web.login")),
            esc(&st.t("web.key_hint"))
        ),
    )
}

#[derive(serde::Deserialize)]
struct LoginForm {
    user: String,
    password: String,
}

async fn login(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, Form(f): Form<LoginForm>) -> Response {
    if st.sessions.locked(addr.ip()) {
        return (StatusCode::TOO_MANY_REQUESTS, login_page(&st, Some(&st.t("web.locked")))).into_response();
    }
    let cfg = st.config();
    let Some(w) = auth::login_password(&cfg, f.user.trim(), &f.password) else {
        st.sessions.failed(addr.ip());
        log::warn!("Connexion web refusée depuis {}", addr.ip());
        return (StatusCode::UNAUTHORIZED, login_page(&st, Some(&st.t("web.bad_login")))).into_response();
    };
    // Double authentification active : la session attend le code (second pas).
    if let Some(res) = super::account::second_step(&st, &w) {
        return res;
    }
    st.sessions.succeeded(addr.ip());
    open_session(&st, w)
}

/// Ouvre la session et renvoie vers l'accueil (connexion réussie).
pub(super) fn open_session(st: &AppState, w: Who) -> Response {
    let token = st.sessions.create(w);
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(header::SET_COOKIE, set_cookie(st, &token));
    res
}

async fn key_login(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, UrlPath(key): UrlPath<String>) -> Response {
    if st.sessions.locked(addr.ip()) {
        return (StatusCode::TOO_MANY_REQUESTS, login_page(&st, Some(&st.t("web.locked")))).into_response();
    }
    let cfg = st.config();
    let Some(w) = auth::login_key(&cfg, &key) else {
        st.sessions.failed(addr.ip());
        return (StatusCode::UNAUTHORIZED, login_page(&st, Some(&st.t("web.bad_key")))).into_response();
    };
    st.sessions.succeeded(addr.ip());
    let token = st.sessions.create(w);
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(header::SET_COOKIE, set_cookie(&st, &token));
    res
}

#[derive(serde::Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn logout(State(st): St, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Some((_, session)) = who(&st, &headers) {
        if f.csrf == csrf(&session) {
            st.sessions.remove(&session);
            st.journal.forget(&session);
        }
    }
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("rs_session=; Path=/; Max-Age=0"));
    res
}

// ─── Fichiers ─────────────────────────────────────────────────────────────────

/// Identité, droit effectif et chemin réel d'une requête sur un partage.
pub(super) fn access(st: &AppState, headers: &HeaderMap, share: &str, rel: &str, must_exist: bool) -> Result<(Who, String, Right, PathBuf), Response> {
    let Some((w, session)) = who(st, headers) else { return Err(Redirect::to("/").into_response()) };
    let cfg = st.config();
    let Some(s) = cfg.share(share) else { return Err(not_found(st)) };
    let rights = auth::rights_of(&cfg, &w).cloned().unwrap_or_default();
    let right = cfg.effective(&rights, share);
    if !right.can_read() {
        return Err(forbidden(st));
    }
    match resolve(&s.path, rel, must_exist) {
        Ok(p) => Ok((w, session, right, p)),
        Err(PathError::ShareMissing) => Err(not_found(st)),
        Err(PathError::Forbidden) => Err(if must_exist { not_found(st) } else { forbidden(st) }),
    }
}

async fn browse_root(st: St, headers: HeaderMap, UrlPath(share): UrlPath<String>) -> Response {
    browse(st, headers, UrlPath((share, String::new()))).await
}

/// Partage de fichiers : liste des fichiers choisis, ou téléchargement de l'un d'eux.
async fn browse_collection(st: &AppState, headers: &HeaderMap, share: &crate::config::Share, rel: &str) -> Response {
    let Some((w, _)) = who(st, headers) else { return Redirect::to("/").into_response() };
    let cfg = st.config();
    let rights = auth::rights_of(&cfg, &w).cloned().unwrap_or_default();
    if !cfg.effective(&rights, &share.name).can_read() {
        return forbidden(st);
    }
    let parts = match crate::paths::clean_parts(rel) {
        Ok(p) => p,
        Err(_) => return not_found(st),
    };
    match parts.as_slice() {
        [] => {}
        [name] => {
            return match share.collection_file(name).filter(|p| p.is_file()) {
                Some(p) => download(st, headers, p).await,
                None => not_found(st),
            };
        }
        _ => return not_found(st),
    }
    let mut rows = String::new();
    for f in &share.files {
        let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let size = std::fs::metadata(f).ok().filter(|m| m.is_file()).map(|m| human(m.len()));
        let cell = match size {
            Some(s) => format!("<a href=\"/files/{}/{}\">{}</a></td><td class=\"muted\">{s}", enc(&share.name), enc(&name), esc(&name)),
            None => format!("{} </td><td class=\"muted\">{}", esc(&name), esc(&st.t("web.not_found"))),
        };
        rows.push_str(&format!("<tr><td>{cell}</td></tr>"));
    }
    let crumbs = format!("<a href=\"/\">{}</a> / {}", esc(&st.t("web.shares")), esc(&share.name));
    let body = format!("<div class=\"muted\">{crumbs}</div><h1>{}</h1><div class=\"card\"><table>{rows}</table></div>", esc(&share.name));
    page(st, &share.name, &body).into_response()
}

/// Adresse d'un élément pour une famille de routes (`files`, `view`, `raw`, `zip`…), sans barre finale.
pub(super) fn route(prefix: &str, share: &str, rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let p = enc_path(&parts);
    if p.is_empty() { format!("/{prefix}/{}", enc(share)) } else { format!("/{prefix}/{}/{p}", enc(share)) }
}

async fn browse(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>) -> Response {
    if let Some(s) = st.config().share(&share).filter(|s| s.is_collection()).cloned() {
        return browse_collection(&st, &headers, &s, &rel).await;
    }
    let (_, session, right, path) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if path.is_file() {
        return download(&st, &headers, &path).await;
    }
    let mut entries: Vec<(bool, String, u64)> = match std::fs::read_dir(&path) {
        Ok(it) => it
            .flatten()
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                let name = e.file_name().to_string_lossy().into_owned();
                // Fichiers en cours d'envoi : invisibles tant qu'ils ne sont pas complets.
                (!name.ends_with(UPLOAD_TMP_SUFFIX)).then_some((meta.is_dir(), name, meta.len()))
            })
            .collect(),
        Err(_) => return forbidden(&st),
    };
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let here = parts.join("/");
    let can_write = right.can_write();
    let token = csrf(&session);

    // Fil d'Ariane : chaque niveau est aussi une cible de dépôt pour déplacer vers le haut.
    let drop = |p: &str| if can_write { format!(" data-droppath=\"{}\"", esc(p)) } else { String::new() };
    let mut crumbs = format!(
        "<a href=\"/\">{}</a> / <a href=\"{}/\"{}>{}</a>",
        esc(&st.t("web.shares")),
        route("files", &share, ""),
        drop(""),
        esc(&share)
    );
    for i in 0..parts.len() {
        let sub = parts[..=i].join("/");
        crumbs.push_str(&format!(" / <a href=\"{}/\"{}>{}</a>", route("files", &share, &sub), drop(&sub), esc(parts[i])));
    }
    let up = if parts.is_empty() { "/".to_string() } else { format!("{}/", route("files", &share, &files::parent_rel(&here))) };

    let mut rows = String::new();
    for (is_dir, name, size) in &entries {
        let child = files::join_rel(&here, name);
        let kind = if *is_dir { None } else { super::preview::kind_of(name) };
        let (open, dl) = if *is_dir {
            (format!("{}/", route("files", &share, &child)), route("zip", &share, &child))
        } else {
            let file = route("files", &share, &child);
            (if kind.is_some() { route("view", &share, &child) } else { file.clone() }, file)
        };
        let size_text = if *is_dir { String::new() } else { human(*size) };
        let target = route("op", &share, &child);
        let actions = if can_write {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"{target}\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"op\" value=\"rename\"><input name=\"name\" value=\"{n}\" size=\"14\"><button class=\"alt\">{ren}</button></form> \
                 <form class=\"inline\" method=\"post\" action=\"{target}\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"op\" value=\"delete\"><input type=\"hidden\" name=\"name\" value=\"\"><button class=\"alt\">{del}</button></form>",
                n = esc(name),
                ren = esc(&st.t("web.rename")),
                del = esc(&st.t("web.delete"))
            )
        } else {
            String::new()
        };
        let row_attrs = format!(
            " data-path=\"{}\" data-dl=\"{}\" data-open=\"{}\" data-view=\"{}\"{}{}",
            esc(&child),
            esc(&dl),
            esc(&open),
            if kind.is_some() { 1 } else { 0 },
            if can_write { " draggable=\"true\"" } else { "" },
            if can_write && *is_dir { format!(" data-droppath=\"{}\"", esc(&child)) } else { String::new() }
        );
        rows.push_str(&format!(
            "<tr{row_attrs}><td>{}<a href=\"{}\">{}</a></td><td class=\"muted\">{size_text}</td><td><a href=\"{}\" title=\"{dl_title}\">&#11015;</a> {actions}</td></tr>",
            if *is_dir { "&#128193; " } else { "" },
            esc(&open),
            esc(name),
            esc(&dl),
            dl_title = esc(&st.t("web.download"))
        ));
    }
    if rows.is_empty() {
        rows = format!("<tr><td class=\"muted\">{}</td></tr>", esc(&st.t("web.empty")));
    }

    // Barre d'outils : navigation, actions sur la sélection, annulation.
    let mut bar = format!(
        "<div class=\"bar\"><button type=\"button\" id=\"nav-back\" class=\"alt\" title=\"{b}\">&larr;</button><button type=\"button\" id=\"nav-fwd\" class=\"alt\" title=\"{f}\">&rarr;</button>\
         <a class=\"btn\" href=\"{up}\" title=\"{u}\">&uarr;</a>\
         <button type=\"button\" id=\"act-dl\" disabled>{dl}</button><button type=\"button\" id=\"act-view\" class=\"alt\" disabled>{pv}</button>",
        b = esc(&st.t("web.nav_back")),
        f = esc(&st.t("web.nav_forward")),
        u = esc(&st.t("web.nav_up")),
        dl = esc(&st.t("web.download")),
        pv = esc(&st.t("web.preview"))
    );
    let mut attrs = format!(
        " data-share=\"{}\" data-dir=\"{}\" data-csrf=\"{token}\" data-write=\"{}\" data-t-network=\"{}\" data-t-download-started=\"{}\"",
        esc(&share),
        esc(&here),
        if can_write { 1 } else { 0 },
        esc(&st.t("web.err_network")),
        esc(&st.t("web.download_started"))
    );
    let mut write_forms = String::new();
    if can_write {
        bar.push_str(&format!(
            "<button type=\"button\" id=\"act-undo\" class=\"alt\" title=\"Ctrl+Z\">{}</button><a class=\"btn\" href=\"{}\">{}</a>",
            esc(&st.t("web.undo")),
            route("trash", &share, ""),
            esc(&st.t("web.trash"))
        ));
        let web = st.config().web;
        attrs.push_str(&format!(
            " data-t-uploading=\"{}\" data-t-done=\"{}\" data-max-bytes=\"{}\" data-t-too-big=\"{}\"",
            esc(&st.t("web.uploading")),
            esc(&st.t("web.uploaded")),
            web.max_upload_bytes().unwrap_or(0),
            esc(&st.tf("web.err_too_big", &[("mb", &web.max_upload_mb.to_string())]))
        ));
        let up_base = route("upload", &share, &here);
        write_forms = format!(
            "<div class=\"card\" id=\"dropzone\"><div class=\"muted\">{hint}</div><div id=\"uploads\"></div>\
             <form method=\"post\" action=\"{up_base}?csrf={token}\" enctype=\"multipart/form-data\" style=\"margin-top:8px\"><input type=\"file\" name=\"file\" multiple required> <button>{up}</button></form>\
             <form method=\"post\" action=\"{op_base}\" style=\"margin-top:8px\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"op\" value=\"mkdir\"><input name=\"name\" required placeholder=\"{ph}\"> <button class=\"alt\">{mk}</button></form></div>",
            hint = esc(&st.t("web.drop_hint")),
            op_base = route("op", &share, &here),
            up = esc(&st.t("web.upload")),
            ph = esc(&st.t("web.folder_name")),
            mk = esc(&st.t("web.mkdir"))
        );
    }
    bar.push_str("<span id=\"status\" class=\"muted\"></span></div>");
    let body = format!(
        "<div class=\"muted\">{crumbs}</div><h1>{}</h1>{bar}{write_forms}<div class=\"card\"><table>{rows}</table></div>",
        esc(parts.last().copied().unwrap_or(&share))
    );
    page_with(&st, &share, &body, &attrs, true).into_response()
}

pub fn human(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{bytes} B") } else { format!("{v:.1} {}", U[i]) }
}

/// En-tête `Content-Disposition: attachment` (nom ASCII de repli + nom UTF-8 encodé).
pub(super) fn attachment_header(name: &str) -> String {
    let ascii: String = name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' { c } else { '_' }).collect();
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{}", enc(name))
}

/// Téléchargement en flux (fichiers de toute taille, mémoire constante), **reprenable** :
/// un en-tête `Range` envoie seulement la suite (téléchargement d'une image ISO interrompu,
/// gestionnaires de téléchargement, futur démarrage réseau).
pub(super) async fn download(st: &AppState, headers: &HeaderMap, path: &std::path::Path) -> Response {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let Ok(mut file) = tokio::fs::File::open(path).await else { return forbidden(st) };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let disposition = attachment_header(&name);
    let range = super::preview::parse_range(headers.get(header::RANGE).and_then(|v| v.to_str().ok()), len);
    let (status, start, count) = match range {
        super::preview::RangeReq::Full => (StatusCode::OK, 0, len),
        super::preview::RangeReq::Partial(s, e) => (StatusCode::PARTIAL_CONTENT, s, e - s + 1),
        super::preview::RangeReq::Unsatisfiable => {
            let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                res.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return res;
        }
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return forbidden(st);
    }
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file.take(count)));
    let mut res = Response::new(body);
    *res.status_mut() = status;
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status == StatusCode::PARTIAL_CONTENT {
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{len}", start + count - 1)) {
            h.insert(header::CONTENT_RANGE, v);
        }
    }
    res
}

// ─── Bibliothèque ISO (séparée des partages) ──────────────────────────────────

/// Adresse privée (réseau local, bouclage, lien local) : l'accès libre de la bibliothèque
/// ne vaut que pour elles, jamais depuis Internet.
pub(super) fn is_local(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local(IpAddr::V4(v4));
            }
            let seg = v6.segments()[0];
            v6.is_loopback() || (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80
        }
    }
}

/// Dossier de la bibliothèque si elle est active et que la requête y a accès : compte ou
/// clé connectés, ou accès libre réglé et adresse locale.
fn iso_root(st: &AppState, headers: &HeaderMap, addr: SocketAddr) -> Result<PathBuf, Response> {
    let cfg = st.config();
    if !cfg.iso.enabled || !cfg.iso.root.is_dir() {
        return Err(not_found(st));
    }
    let signed_in = who(st, headers).is_some();
    if signed_in || (cfg.iso.open_lan && is_local(addr.ip())) {
        Ok(cfg.iso.root.clone())
    } else {
        Err(Redirect::to("/").into_response())
    }
}

/// Adresse de téléchargement d'une image (chaque segment encodé).
fn iso_url(rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    format!("/iso/file/{}", enc_path(&parts))
}

/// Page de la bibliothèque : une ligne par image (dossier, taille, date, SHA-256,
/// téléchargement), et le fichier `SHA256SUMS`. Les empreintes manquantes se calculent en
/// arrière-plan : la page se rafraîchit seule tant qu'il en manque.
async fn iso_page(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let root = match iso_root(&st, &headers, addr) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let files = tokio::task::spawn_blocking(move || super::iso::scan(&root)).await.unwrap_or_default();
    let mut rows = String::new();
    let mut pending = 0;
    for f in &files {
        let sum = match st.iso_sums.get(f) {
            super::iso::SumState::Ready(h) => format!("<code class=\"sum\">{}</code>", esc(&h)),
            super::iso::SumState::Pending => {
                pending += 1;
                format!("<span class=\"muted\">{}</span>", esc(&st.t("iso.computing")))
            }
        };
        rows.push_str(&format!(
            "<tr><td><a href=\"{dl}\"><strong>{name}</strong></a><div class=\"muted\">{folder}</div></td><td>{size}</td><td class=\"muted\">{date}</td><td>{sum}</td><td><a class=\"btn\" href=\"{dl}\">{download}</a></td></tr>",
            dl = esc(&iso_url(&f.rel)),
            name = esc(f.name()),
            folder = esc(f.folder()),
            size = esc(&human(f.size)),
            date = esc(&super::api::format_utc(f.modified)),
            download = esc(&st.t("web.download")),
        ));
    }
    if files.is_empty() {
        rows = format!("<tr><td class=\"muted\" colspan=\"5\">{}</td></tr>", esc(&st.t("iso.empty")));
    }
    let total: u64 = files.iter().map(|f| f.size).sum();
    let note = if pending > 0 { format!("<p class=\"muted\">{}</p>", esc(&st.tf("iso.pending", &[("n", &pending.to_string())]))) } else { String::new() };
    let body = format!(
        "<div class=\"top\"><div><h1>{title}</h1><div class=\"muted\">{summary}</div></div><div class=\"bar\"><a class=\"btn\" href=\"/\">&larr; {back}</a><a class=\"btn\" href=\"/iso/SHA256SUMS\">SHA256SUMS</a></div></div>\
         {note}<div class=\"card\"><table class=\"iso\"><tr><th>{c_name}</th><th>{c_size}</th><th>{c_date}</th><th>SHA-256</th><th></th></tr>{rows}</table></div><p class=\"muted\">{help}</p>",
        title = esc(&st.t("iso.library")),
        summary = esc(&st.tf("iso.summary", &[("n", &files.len().to_string()), ("size", &human(total))])),
        back = esc(&st.t("web.back")),
        c_name = esc(&st.t("iso.col_name")),
        c_size = esc(&st.t("iso.col_size")),
        c_date = esc(&st.t("iso.col_date")),
        help = esc(&st.t("iso.help")),
    );
    let mut res = page(&st, &st.t("iso.library"), &body).into_response();
    // Rafraîchissement doux tant que des empreintes se calculent (en-tête, pas de script).
    if pending > 0 {
        res.headers_mut().insert(header::REFRESH, HeaderValue::from_static("10"));
    }
    res
}

/// Fichier `SHA256SUMS` (format de `sha256sum -c`) des images dont l'empreinte est prête.
async fn iso_sums_file(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let root = match iso_root(&st, &headers, addr) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let files = tokio::task::spawn_blocking(move || super::iso::scan(&root)).await.unwrap_or_default();
    let text = st.iso_sums.sums_file(&files);
    let mut res = Response::new(Body::from(text));
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    if let Ok(v) = HeaderValue::from_str(&attachment_header("SHA256SUMS")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    res
}

/// Téléchargement d'une image de la bibliothèque (reprenable). Chemin vérifié, et seules
/// les images disque sont servies : le reste du dossier n'est jamais accessible ici.
async fn iso_file(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, UrlPath(rel): UrlPath<String>) -> Response {
    let root = match iso_root(&st, &headers, addr) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let name = rel.rsplit('/').next().unwrap_or("");
    if !super::iso::is_image(name) || rel.split('/').any(|p| p.starts_with('.')) {
        return not_found(&st);
    }
    match resolve(&root, &rel, true) {
        Ok(path) if path.is_file() => download(&st, &headers, &path).await,
        _ => not_found(&st),
    }
}

#[derive(serde::Deserialize)]
struct CsrfQuery {
    csrf: Option<String>,
}

/// Suffixe des fichiers en cours d'envoi (renommés une fois complets).
pub(super) const UPLOAD_TMP_SUFFIX: &str = ".rspart";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum UploadError {
    /// Nom ou emplacement refusé.
    Forbidden,
    /// Au-delà de la taille maximale réglée.
    TooBig,
    Io,
}

/// Enregistre un champ de fichier d'un formulaire multipart dans `dir` (dossier déjà vérifié).
/// Le fichier est écrit sous un nom provisoire puis renommé : un envoi interrompu ou trop
/// gros ne laisse jamais de fichier à moitié écrit. Un fichier du même nom n'est jamais
/// écrasé : le nouveau reçoit un nom libre (`a (2).txt`). Renvoie le nom enregistré.
pub(super) async fn store_field(dir: &std::path::Path, field: &mut axum::extract::multipart::Field<'_>, max: Option<u64>) -> Result<String, UploadError> {
    use tokio::io::AsyncWriteExt;
    let name = field.file_name().unwrap_or("").to_string();
    // Seul le nom de fichier compte : aucun dossier imposé par le navigateur.
    let name = name.rsplit(['/', '\\']).next().unwrap_or("").to_string();
    if !crate::paths::clean_parts(&name).is_ok_and(|p| p.len() == 1) || name.ends_with(UPLOAD_TMP_SUFFIX) {
        return Err(UploadError::Forbidden);
    }
    let mut rnd = [0u8; 6];
    getrandom::getrandom(&mut rnd).map_err(|_| UploadError::Io)?;
    let tmp = dir.join(format!(".{}{UPLOAD_TMP_SUFFIX}", hex::encode(rnd)));
    let result = async {
        let mut file = tokio::fs::File::create(&tmp).await.map_err(|_| UploadError::Io)?;
        let mut total = 0u64;
        while let Ok(Some(chunk)) = field.chunk().await {
            total += chunk.len() as u64;
            if max.is_some_and(|m| total > m) {
                return Err(UploadError::TooBig);
            }
            file.write_all(&chunk).await.map_err(|_| UploadError::Io)?;
        }
        file.flush().await.map_err(|_| UploadError::Io)?;
        let final_name = files::unique_name(dir, &name);
        tokio::fs::rename(&tmp, dir.join(&final_name)).await.map_err(|_| UploadError::Io)?;
        Ok(final_name)
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    result
}

async fn upload_root(st: St, headers: HeaderMap, UrlPath(share): UrlPath<String>, q: Query<CsrfQuery>, m: Multipart) -> Response {
    upload(st, headers, UrlPath((share, String::new())), q, m).await
}

/// Envoi par le formulaire classique (sans JavaScript) : redirige vers le dossier.
async fn upload(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>, Query(q): Query<CsrfQuery>, mut m: Multipart) -> Response {
    let (w, session, right, dir) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !right.can_write() || q.csrf.as_deref() != Some(csrf(&session).as_str()) || !dir.is_dir() {
        return forbidden(&st);
    }
    let max = st.config().web.max_upload_bytes();
    while let Ok(Some(mut field)) = m.next_field().await {
        if field.file_name().is_none() {
            continue;
        }
        match store_field(&dir, &mut field, max).await {
            Ok(name) => log::info!("Envoi par {} : {}/{}", w.display(), share, name),
            Err(UploadError::TooBig) => return (StatusCode::PAYLOAD_TOO_LARGE, page(&st, &st.t("web.forbidden"), &format!("<p class=\"err\">{}</p><p><a href=\"{}\">{}</a></p>", esc(&st.tf("web.err_too_big", &[("mb", &st.config().web.max_upload_mb.to_string())])), back_url(&share, &rel), esc(&st.t("web.back"))))).into_response(),
            Err(_) => return forbidden(&st),
        }
    }
    Redirect::to(&back_url(&share, &rel)).into_response()
}

pub(super) fn back_url(share: &str, rel: &str) -> String {
    format!("{}/", route("files", share, rel))
}

#[derive(serde::Deserialize)]
struct OpForm {
    csrf: String,
    op: String,
    #[serde(default)]
    name: String,
}

async fn op_root(st: St, headers: HeaderMap, UrlPath(share): UrlPath<String>, f: Form<OpForm>) -> Response {
    op(st, headers, UrlPath((share, String::new())), f).await
}

/// Création de dossier, renommage, suppression (formulaires de la page). Renommer et
/// supprimer sont inscrits dans le journal d'annulation ; supprimer = mise à la corbeille.
async fn op(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>, Form(f): Form<OpForm>) -> Response {
    let (w, session, right, target) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !right.can_write() || f.csrf != csrf(&session) {
        return forbidden(&st);
    }
    let Some(root) = st.config().share(&share).map(|s| s.path.clone()) else { return not_found(&st) };
    let rel_clean = crate::paths::clean_parts(&rel).unwrap_or_default().join("/");
    let parent_rel = files::parent_rel(&rel_clean);
    let new_name = f.name.trim();
    let name_ok = !new_name.is_empty() && crate::paths::clean_parts(new_name).is_ok_and(|p| p.len() == 1);
    let ok = match f.op.as_str() {
        // Création d'un sous-dossier dans le dossier courant (cible = dossier courant).
        "mkdir" if name_ok && target.is_dir() => resolve(&target, new_name, false).map_err(|_| ()).and_then(|p| std::fs::create_dir(p).map_err(|_| ())).is_ok(),
        // Renommer / supprimer : jamais la racine du partage.
        "rename" if name_ok && !rel_clean.is_empty() => {
            let to = files::join_rel(&parent_rel, new_name);
            let moved = files::move_exact(&root, &rel_clean, &to).is_ok();
            if moved {
                st.journal.push(&session, Undo::Move { share: share.clone(), from_rel: rel_clean.clone(), to_rel: to });
            }
            moved
        }
        "delete" if !rel_clean.is_empty() => delete_to_trash(&st, &session, &w, &share, &root, &rel_clean).is_ok(),
        _ => false,
    };
    if !ok {
        return forbidden(&st);
    }
    log::info!("{} par {} : {}/{}", f.op, w.display(), share, rel_clean);
    let back = if f.op == "mkdir" { back_url(&share, &rel) } else { back_url(&share, &parent_rel) };
    Redirect::to(&back).into_response()
}

/// Met un élément du partage à la corbeille et l'inscrit dans le journal d'annulation.
pub(super) fn delete_to_trash(st: &AppState, session: &str, who: &Who, share: &str, root: &std::path::Path, rel: &str) -> Result<(), files::FsError> {
    let item = files::item_path(root, rel)?;
    let meta = trash::Meta {
        share: share.to_string(),
        rel: rel.to_string(),
        name: files::file_name_of(rel).unwrap_or_default(),
        user: who.display().to_string(),
        deleted_at: trash::now_secs(),
        is_dir: item.is_dir(),
    };
    let id = st.trash.put(meta, &item)?;
    st.journal.push(session, Undo::Delete { share: share.to_string(), trash_id: id });
    st.purge_trash();
    Ok(())
}

// ─── WebDAV ───────────────────────────────────────────────────────────────────

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    use base64::Engine;
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic "))?;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

fn dav_unauthorized() -> Response {
    let mut res = (StatusCode::UNAUTHORIZED, "").into_response();
    res.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Rusty Share\", charset=\"UTF-8\""));
    res
}

/// Méthodes WebDAV qui ne modifient rien.
fn read_only_method(m: &Method) -> bool {
    matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS" | "PROPFIND")
}

async fn dav(State(st): St, ConnectInfo(addr): ConnectInfo<SocketAddr>, UrlPath(params): UrlPath<HashMap<String, String>>, req: Request) -> Response {
    let share = params.get("share").cloned().unwrap_or_default();
    if !valid_share_name(&share) {
        return not_found(&st);
    }
    if st.sessions.locked(addr.ip()) {
        return (StatusCode::TOO_MANY_REQUESTS, "").into_response();
    }
    let Some((user, pass)) = basic_credentials(req.headers()) else { return dav_unauthorized() };
    // Identifiant « key » : le mot de passe est une clé d'accès.
    let cache_key = hex::encode(Sha256::digest(format!("{user}\0{pass}").as_bytes()));
    let cached = st.dav_cache.lock().ok().and_then(|c| c.get(&cache_key).filter(|(_, t)| t.elapsed() < DAV_CACHE).map(|(w, _)| w.clone()));
    let cfg = st.config();
    let who = match cached {
        Some(w) => w,
        None => {
            let w = if user == "key" { auth::login_key(&cfg, &pass) } else { auth::login_password(&cfg, &user, &pass) };
            let Some(w) = w else {
                st.sessions.failed(addr.ip());
                return dav_unauthorized();
            };
            st.sessions.succeeded(addr.ip());
            if let Ok(mut c) = st.dav_cache.lock() {
                c.retain(|_, (_, t)| t.elapsed() < DAV_CACHE);
                c.insert(cache_key, (w.clone(), Instant::now()));
            }
            w
        }
    };
    // Les partages de fichiers ne sont proposés que sur la page web.
    let Some(s) = cfg.share(&share).filter(|s| !s.is_collection()).cloned() else { return not_found(&st) };
    let rights = auth::rights_of(&cfg, &who).cloned().unwrap_or_default();
    let right = cfg.effective(&rights, &share);
    let allowed = if read_only_method(req.method()) { right.can_read() } else { right.can_write() };
    if !allowed {
        return (StatusCode::FORBIDDEN, "").into_response();
    }
    let Ok(root) = s.path.canonicalize() else { return not_found(&st) };
    let handler = dav_server::DavHandler::builder()
        .filesystem(dav_server::localfs::LocalFs::new(root, false, false, false))
        .locksystem(dav_server::fakels::FakeLs::new())
        .strip_prefix(format!("/dav/{share}"))
        .build_handler();
    handler.handle(req).await.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_is_escaped() {
        assert_eq!(esc("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    }

    #[test]
    fn urls_are_encoded_per_segment() {
        assert_eq!(enc_path(&["Mes photos", "été"]), "Mes%20photos/%C3%A9t%C3%A9");
    }

    #[test]
    fn csrf_depends_on_session() {
        assert_ne!(csrf("a"), csrf("b"));
        assert_eq!(csrf("a"), csrf("a"));
    }

    #[test]
    fn basic_auth_is_parsed() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic YW5uYTpzM2NyZXQ6eA=="));
        assert_eq!(basic_credentials(&h), Some(("anna".into(), "s3cret:x".into())));
    }

    #[test]
    fn only_safe_methods_are_read_only() {
        assert!(read_only_method(&Method::GET));
        assert!(read_only_method(&Method::from_bytes(b"PROPFIND").unwrap()));
        assert!(!read_only_method(&Method::PUT));
        assert!(!read_only_method(&Method::from_bytes(b"MKCOL").unwrap()));
        assert!(!read_only_method(&Method::from_bytes(b"LOCK").unwrap()));
    }
}
