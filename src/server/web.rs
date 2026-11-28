//! Pages web (connexion, navigation, téléchargement, envoi, administration) et WebDAV.
//!
//! Sécurité :
//! - fichiers toujours servis en téléchargement (`attachment` + `nosniff`) : un fichier
//!   HTML partagé ne peut pas s'exécuter sur l'origine du serveur ;
//! - aucune ligne de JavaScript, politique de sécurité du contenu stricte ;
//! - formulaires protégés par un jeton CSRF lié à la session ;
//! - cookie de session HttpOnly, SameSite=Strict, Secure en HTTPS ;
//! - droits relus dans la configuration à chaque requête ;
//! - blocage temporaire d'une adresse après trop d'échecs de connexion.

use crate::auth::{self, Sessions, Who};
use crate::config::{valid_share_name, Account, AccessKey, Config, Right};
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
}

impl AppState {
    pub fn new(cfg: Arc<RwLock<Config>>, data_dir: PathBuf, https: bool, texts: crate::lang::Lang) -> Self {
        Self { cfg, data_dir, https, sessions: Sessions::default(), dav_cache: Mutex::new(HashMap::new()), texts }
    }
    fn t(&self, key: &str) -> String {
        self.texts.t(key)
    }
    fn config(&self) -> Config {
        self.cfg.read().map(|c| c.clone()).unwrap_or_default()
    }
}

type St = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/key/{key}", get(key_login))
        // Chaque adresse existe avec et sans barre finale : un joker vide ne correspond
        // à aucune route, et les clients WebDAV demandent toujours « /partage/ ».
        .route("/files/{share}", get(browse_root))
        .route("/files/{share}/", get(browse_root))
        .route("/files/{share}/{*path}", get(browse))
        .route("/upload/{share}", post(upload_root))
        .route("/upload/{share}/", post(upload_root))
        .route("/upload/{share}/{*path}", post(upload))
        .route("/op/{share}", post(op_root))
        .route("/op/{share}/", post(op_root))
        .route("/op/{share}/{*path}", post(op))
        .route("/admin", get(admin).post(admin_post))
        .route("/dav/{share}", any(dav))
        .route("/dav/{share}/", any(dav))
        .route("/dav/{share}/{*path}", any(dav))
        .with_state(state)
        .layer(axum::middleware::map_response(security_headers))
        .layer(axum::extract::DefaultBodyLimit::disable())
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'"),
    );
    res
}

// ─── Utilitaires HTML ─────────────────────────────────────────────────────────

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Encodage d'un segment d'adresse (noms de fichiers avec espaces, accents…).
fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn enc_path(parts: &[&str]) -> String {
    parts.iter().filter(|p| !p.is_empty()).map(|p| enc(p)).collect::<Vec<_>>().join("/")
}

/// Mise en page commune, couleurs de la charte Rusty Suite.
fn page(st: &AppState, title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - Rusty Share</title><style>
body{{margin:0;background:#0B1120;color:#F1F5F9;font:15px/1.5 Inter,"Segoe UI",Arial,sans-serif}}
main{{max-width:960px;margin:0 auto;padding:24px 16px}}a{{color:#2DD4BF}}h1{{font-size:22px;margin:0 0 4px}}
.card{{background:#111827;border:1px solid #263042;border-radius:10px;padding:16px;margin:16px 0}}
.muted{{color:#A3AEBF;font-size:13px}}table{{width:100%;border-collapse:collapse}}td,th{{padding:6px 8px;border-bottom:1px solid #263042;text-align:left}}
input,select,button{{font:inherit;color:#F1F5F9;background:#0F172A;border:1px solid #3B4A63;border-radius:6px;padding:6px 10px}}
button{{background:#F97316;color:#111827;border:0;font-weight:600;cursor:pointer}}button.alt{{background:#1A2333;color:#F1F5F9;border:1px solid #3B4A63}}
form.inline{{display:inline}}.top{{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}}
.err{{color:#FCA5A5}}</style></head><body><main>{body}</main></body></html>"#,
        lang = esc(&st.texts.code().to_lowercase()),
        title = esc(title),
        body = body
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

fn who(st: &AppState, headers: &HeaderMap) -> Option<(Who, String)> {
    let token = cookie_token(headers)?;
    st.sessions.get(&token).map(|w| (w, token))
}

/// Jeton CSRF d'une session : dérivé du jeton de session, invisible pour un autre site.
fn csrf(session: &str) -> String {
    hex::encode(&Sha256::digest(format!("csrf:{session}").as_bytes())[..16])
}

fn set_cookie(st: &AppState, token: &str) -> HeaderValue {
    let secure = if st.https { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}")).unwrap_or(HeaderValue::from_static(""))
}

fn forbidden(st: &AppState) -> Response {
    (StatusCode::FORBIDDEN, page(st, &st.t("web.forbidden"), &format!("<h1>{}</h1><p><a href=\"/\">{}</a></p>", esc(&st.t("web.forbidden")), esc(&st.t("web.back"))))).into_response()
}

fn not_found(st: &AppState) -> Response {
    (StatusCode::NOT_FOUND, page(st, &st.t("web.not_found"), &format!("<h1>{}</h1><p><a href=\"/\">{}</a></p>", esc(&st.t("web.not_found")), esc(&st.t("web.back"))))).into_response()
}

// ─── Connexion ────────────────────────────────────────────────────────────────

async fn home(State(st): St, headers: HeaderMap) -> Response {
    let Some((w, session)) = who(&st, &headers) else { return login_page(&st, None).into_response() };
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
    let admin = if w.is_admin() { format!("<a href=\"/admin\">{}</a> ", esc(&st.t("web.admin"))) } else { String::new() };
    let body = format!(
        "<div class=\"top\"><div><h1>Rusty Share</h1><div class=\"muted\">{} {}</div></div><div>{admin}<form class=\"inline\" method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button class=\"alt\">{}</button></form></div></div>\
         <div class=\"card\"><table>{rows}</table></div><p class=\"muted\">{}</p>",
        esc(&st.t("web.signed_in_as")),
        esc(w.display()),
        csrf(&session),
        esc(&st.t("web.logout")),
        esc(&st.t("web.dav_hint"))
    );
    page(&st, "Rusty Share", &body).into_response()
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
    st.sessions.succeeded(addr.ip());
    let token = st.sessions.create(w);
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(header::SET_COOKIE, set_cookie(&st, &token));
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
        }
    }
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("rs_session=; Path=/; Max-Age=0"));
    res
}

// ─── Fichiers ─────────────────────────────────────────────────────────────────

/// Identité, droit effectif et chemin réel d'une requête sur un partage.
fn access(st: &AppState, headers: &HeaderMap, share: &str, rel: &str, must_exist: bool) -> Result<(Who, String, Right, PathBuf), Response> {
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
                Some(p) => download(st, p).await,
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

async fn browse(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>) -> Response {
    if let Some(s) = st.config().share(&share).filter(|s| s.is_collection()).cloned() {
        return browse_collection(&st, &headers, &s, &rel).await;
    }
    let (_, session, right, path) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if path.is_file() {
        return download(&st, &path).await;
    }
    let mut entries: Vec<(bool, String, u64)> = match std::fs::read_dir(&path) {
        Ok(it) => it
            .flatten()
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                Some((meta.is_dir(), e.file_name().to_string_lossy().into_owned(), meta.len()))
            })
            .collect(),
        Err(_) => return forbidden(&st),
    };
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let here = enc_path(&parts);
    let base = if here.is_empty() { format!("/files/{}/", enc(&share)) } else { format!("/files/{}/{here}/", enc(&share)) };
    let op_base = if here.is_empty() { format!("/op/{}", enc(&share)) } else { format!("/op/{}/{here}", enc(&share)) };
    let up_base = if here.is_empty() { format!("/upload/{}", enc(&share)) } else { format!("/upload/{}/{here}", enc(&share)) };
    let token = csrf(&session);

    // Fil d'Ariane.
    let mut crumbs = format!("<a href=\"/\">{}</a> / <a href=\"/files/{}/\">{}</a>", esc(&st.t("web.shares")), enc(&share), esc(&share));
    for i in 0..parts.len() {
        crumbs.push_str(&format!(" / <a href=\"/files/{}/{}/\">{}</a>", enc(&share), enc_path(&parts[..=i]), esc(parts[i])));
    }
    let mut rows = String::new();
    for (is_dir, name, size) in &entries {
        let href = format!("{base}{}{}", enc(name), if *is_dir { "/" } else { "" });
        let size_text = if *is_dir { String::new() } else { human(*size) };
        let actions = if right.can_write() {
            let target = if here.is_empty() { format!("/op/{}/{}", enc(&share), enc(name)) } else { format!("/op/{}/{here}/{}", enc(&share), enc(name)) };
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
        rows.push_str(&format!(
            "<tr><td>{}<a href=\"{href}\">{}</a></td><td class=\"muted\">{size_text}</td><td>{actions}</td></tr>",
            if *is_dir { "&#128193; " } else { "" },
            esc(name)
        ));
    }
    if rows.is_empty() {
        rows = format!("<tr><td class=\"muted\">{}</td></tr>", esc(&st.t("web.empty")));
    }
    let write_forms = if right.can_write() {
        format!(
            "<div class=\"card\"><form method=\"post\" action=\"{up_base}?csrf={token}\" enctype=\"multipart/form-data\"><input type=\"file\" name=\"file\" multiple required> <button>{up}</button></form>\
             <form method=\"post\" action=\"{op_base}\" style=\"margin-top:8px\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"op\" value=\"mkdir\"><input name=\"name\" required placeholder=\"{ph}\"> <button class=\"alt\">{mk}</button></form></div>",
            up = esc(&st.t("web.upload")),
            ph = esc(&st.t("web.folder_name")),
            mk = esc(&st.t("web.mkdir"))
        )
    } else {
        String::new()
    };
    let body = format!("<div class=\"muted\">{crumbs}</div><h1>{}</h1>{write_forms}<div class=\"card\"><table>{rows}</table></div>", esc(parts.last().copied().unwrap_or(&share)));
    page(&st, &share, &body).into_response()
}

fn human(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{bytes} B") } else { format!("{v:.1} {}", U[i]) }
}

/// Téléchargement en flux (fichiers de toute taille, mémoire constante).
async fn download(st: &AppState, path: &std::path::Path) -> Response {
    let Ok(file) = tokio::fs::File::open(path).await else { return forbidden(st) };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let ascii: String = name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' { c } else { '_' }).collect();
    let disposition = format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{}", enc(&name));
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file));
    let mut res = Response::new(body);
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    res
}

#[derive(serde::Deserialize)]
struct CsrfQuery {
    csrf: Option<String>,
}

async fn upload_root(st: St, headers: HeaderMap, UrlPath(share): UrlPath<String>, q: Query<CsrfQuery>, m: Multipart) -> Response {
    upload(st, headers, UrlPath((share, String::new())), q, m).await
}

async fn upload(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>, Query(q): Query<CsrfQuery>, mut m: Multipart) -> Response {
    let (w, session, right, dir) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !right.can_write() || q.csrf.as_deref() != Some(csrf(&session).as_str()) || !dir.is_dir() {
        return forbidden(&st);
    }
    while let Ok(Some(mut field)) = m.next_field().await {
        let Some(name) = field.file_name().map(str::to_owned) else { continue };
        // Seul le nom de fichier compte : aucun dossier imposé par le navigateur.
        let name = name.rsplit(['/', '\\']).next().unwrap_or("").to_string();
        let target = match resolve(&dir, &name, false) {
            Ok(p) if !name.is_empty() => p,
            _ => return forbidden(&st),
        };
        let Ok(mut file) = tokio::fs::File::create(&target).await else { return forbidden(&st) };
        use tokio::io::AsyncWriteExt;
        while let Ok(Some(chunk)) = field.chunk().await {
            if file.write_all(&chunk).await.is_err() {
                return forbidden(&st);
            }
        }
        log::info!("Envoi par {} : {}/{}", w.display(), share, name);
    }
    Redirect::to(&back_url(&share, &rel)).into_response()
}

fn back_url(share: &str, rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let p = enc_path(&parts);
    if p.is_empty() { format!("/files/{}/", enc(share)) } else { format!("/files/{}/{p}/", enc(share)) }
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

async fn op(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>, Form(f): Form<OpForm>) -> Response {
    let (w, session, right, target) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !right.can_write() || f.csrf != csrf(&session) {
        return forbidden(&st);
    }
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let parent_rel = parts[..parts.len().saturating_sub(1)].join("/");
    let name_ok = !f.name.trim().is_empty() && crate::paths::clean_parts(f.name.trim()).is_ok_and(|p| p.len() == 1);
    let result = match f.op.as_str() {
        // Création d'un sous-dossier dans le dossier courant (cible = dossier courant).
        "mkdir" if name_ok && target.is_dir() => resolve(&target, f.name.trim(), false).map_err(|_| ()).and_then(|p| std::fs::create_dir(p).map_err(|_| ())),
        // Renommer / supprimer : jamais la racine du partage.
        "rename" if name_ok && !parts.is_empty() => {
            let parent = target.parent().map(|p| p.to_path_buf());
            parent.ok_or(()).and_then(|p| resolve(&p, f.name.trim(), false).map_err(|_| ())).and_then(|dest| std::fs::rename(&target, dest).map_err(|_| ()))
        }
        "delete" if !parts.is_empty() => if target.is_dir() { std::fs::remove_dir_all(&target) } else { std::fs::remove_file(&target) }.map_err(|_| ()),
        _ => Err(()),
    };
    if result.is_err() {
        return forbidden(&st);
    }
    log::info!("{} par {} : {}/{}", f.op, w.display(), share, rel);
    let back = if f.op == "mkdir" { back_url(&share, &rel) } else { back_url(&share, &parent_rel) };
    Redirect::to(&back).into_response()
}

// ─── Administration web ───────────────────────────────────────────────────────

fn right_select(st: &AppState, name: &str, current: Right) -> String {
    let mut s = format!("<select name=\"{}\">", esc(name));
    for r in Right::ALL {
        s.push_str(&format!("<option value=\"{:?}\"{}>{}</option>", r, if r == current { " selected" } else { "" }, esc(&st.t(r.key()))));
    }
    s.push_str("</select>");
    s
}

async fn admin(State(st): St, headers: HeaderMap) -> Response {
    let Some((w, session)) = who(&st, &headers) else { return Redirect::to("/").into_response() };
    if !w.is_admin() {
        return forbidden(&st);
    }
    let cfg = st.config();
    let token = csrf(&session);
    let shares: Vec<&str> = cfg.shares.iter().map(|s| s.name.as_str()).collect();
    let head: String = shares.iter().map(|s| format!("<th>{}</th>", esc(s))).collect();
    let mut rows = String::new();
    let mut entity_rows = |kind: &str, id: &str, label: String, rights: &std::collections::BTreeMap<String, Right>, extra: String| {
        let cells: String = shares
            .iter()
            .map(|s| format!("<td>{}</td>", right_select(&st, &format!("r:{s}"), rights.get(*s).copied().unwrap_or_default())))
            .collect();
        rows.push_str(&format!(
            "<tr><form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"{kind}\"><input type=\"hidden\" name=\"id\" value=\"{}\">\
             <td>{label}</td>{cells}<td><button name=\"action\" value=\"save\">{}</button> <button class=\"alt\" name=\"action\" value=\"remove\">{}</button>{extra}</td></form></tr>",
            esc(id),
            esc(&st.t("web.save")),
            esc(&st.t("web.remove"))
        ));
    };
    for a in &cfg.accounts {
        let label = format!("{} <span class=\"muted\">{}</span>", esc(&a.user), if a.admin { esc(&st.t("web.admin")) } else { String::new() });
        entity_rows("account", &a.user, label, &a.rights, String::new());
    }
    for k in &cfg.keys {
        let label = format!("{} <span class=\"muted\">{}</span>", esc(&k.label), esc(&st.t("web.key")));
        entity_rows("key", &k.label, label, &k.rights, String::new());
    }
    let body = format!(
        "<div class=\"top\"><div><h1>{adm}</h1><div class=\"muted\">{intro}</div></div><a href=\"/\">{back}</a></div>\
         <div class=\"card\"><table><tr><th></th>{head}<th></th></tr>{rows}</table></div>\
         <div class=\"card\"><form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"account\"><input type=\"hidden\" name=\"action\" value=\"add\">\
         <b>{add_acc}</b><br><input name=\"id\" placeholder=\"{user}\" required> <input type=\"password\" name=\"password\" placeholder=\"{pw}\" minlength=\"{min}\" required> <label><input type=\"checkbox\" name=\"admin\" value=\"1\"> {adm}</label> <button>{add}</button></form></div>\
         <div class=\"card\"><form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"kind\" value=\"key\"><input type=\"hidden\" name=\"action\" value=\"add\">\
         <b>{add_key}</b><br><input name=\"id\" placeholder=\"{key_label}\" required> <button>{add}</button></form><p class=\"muted\">{key_help}</p></div>",
        adm = esc(&st.t("web.admin")),
        intro = esc(&st.t("web.admin_intro")),
        back = esc(&st.t("web.back")),
        add_acc = esc(&st.t("web.add_account")),
        user = esc(&st.t("web.user")),
        pw = esc(&st.t("web.password")),
        min = auth::MIN_PASSWORD,
        add = esc(&st.t("web.add")),
        add_key = esc(&st.t("web.add_key")),
        key_label = esc(&st.t("web.key_label")),
        key_help = esc(&st.t("web.key_help")),
    );
    page(&st, &st.t("web.admin"), &body).into_response()
}

async fn admin_post(State(st): St, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let Some((w, session)) = who(&st, &headers) else { return Redirect::to("/").into_response() };
    let get = |k: &str| form.get(k).map(String::as_str).unwrap_or("");
    if !w.is_admin() || get("csrf") != csrf(&session) {
        return forbidden(&st);
    }
    let (kind, action, id) = (get("kind"), get("action"), get("id").trim().to_string());
    let rights_from_form = |cfg: &Config| -> std::collections::BTreeMap<String, Right> {
        cfg.shares
            .iter()
            .map(|s| {
                let r = match get(&format!("r:{}", s.name)) {
                    "Read" => Right::Read,
                    "ReadWrite" => Right::ReadWrite,
                    _ => Right::None,
                };
                (s.name.clone(), r)
            })
            .collect()
    };
    let mut shown_key = None;
    {
        let Ok(mut cfg) = st.cfg.write() else { return forbidden(&st) };
        match (kind, action) {
            ("account", "add") if !id.is_empty() && get("password").chars().count() >= auth::MIN_PASSWORD && !cfg.accounts.iter().any(|a| a.user == id) => {
                let Ok(hash) = auth::hash_password(get("password")) else { return forbidden(&st) };
                cfg.accounts.push(Account { user: id, password_hash: hash, admin: get("admin") == "1", rights: Default::default() });
            }
            ("key", "add") if !id.is_empty() && !cfg.keys.iter().any(|k| k.label == id) => {
                let key = auth::random_token();
                cfg.keys.push(AccessKey { label: id, key_hash: auth::key_hash(&key), rights: Default::default() });
                shown_key = Some(key);
            }
            ("account", "save") => {
                let r = rights_from_form(&cfg);
                if let Some(a) = cfg.accounts.iter_mut().find(|a| a.user == id) {
                    a.rights = r;
                }
            }
            ("key", "save") => {
                let r = rights_from_form(&cfg);
                if let Some(k) = cfg.keys.iter_mut().find(|k| k.label == id) {
                    k.rights = r;
                }
            }
            // Un administrateur ne peut pas retirer son propre compte (éviterait de se verrouiller dehors).
            ("account", "remove") if id != w.display() => cfg.accounts.retain(|a| a.user != id),
            ("key", "remove") => cfg.keys.retain(|k| k.label != id),
            _ => return forbidden(&st),
        }
        if let Err(e) = cfg.save(&st.data_dir) {
            log::error!("Configuration non enregistrée : {e}");
        }
    }
    log::info!("Administration web par {} : {kind} {action}", w.display());
    if let Some(key) = shown_key {
        // La clé n'est montrée qu'une fois : seule son empreinte est conservée.
        let body = format!(
            "<h1>{}</h1><div class=\"card\"><p>{}</p><p><code>/key/{}</code></p></div><p><a href=\"/admin\">{}</a></p>",
            esc(&st.t("web.key_created")),
            esc(&st.t("web.key_once")),
            esc(&key),
            esc(&st.t("web.back"))
        );
        return page(&st, &st.t("web.key_created"), &body).into_response();
    }
    Redirect::to("/admin").into_response()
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
