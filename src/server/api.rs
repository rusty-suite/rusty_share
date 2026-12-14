//! Routes de la vue web des fichiers : envoi par glisser-déposer, déplacement, annulation,
//! archive zip, aperçu, corbeille, script de la page.
//!
//! Toutes les routes `/api/` qui modifient quelque chose exigent : une session valide, le
//! droit d'écriture sur le partage, et le jeton CSRF de la session dans l'en-tête
//! `X-CSRF-Token` (un autre site ne peut pas l'envoyer). Elles répondent en JSON
//! `{ "ok": bool, "message": "texte traduit" }`.

use super::files::{self, FsError};
use super::journal::Undo;
use super::preview::{self, Kind, RangeReq};
use super::web::{access, back_url, csrf, esc, forbidden, not_found, page, page_with, route, store_field, who, AppState, St, UploadError};
use super::zipstream::{self, ZipError};
use crate::auth::{self, Who};
use crate::config::Right;
use axum::body::Body;
use axum::extract::{FromRequest, Multipart, Path as UrlPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use std::path::PathBuf;
use std::sync::Arc;

/// Script de la vue fichiers, servi par le serveur (CSP : `script-src 'self'`).
const APP_JS: &str = include_str!("webview.js");
/// Logo du programme (animation d'ouverture des pages web).
const LOGO_SVG: &str = include_str!("../../assets/img/logo-app.svg");

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/static/app.js", get(static_js))
        .route("/static/logo.svg", get(static_logo))
        .route("/api/upload/{share}", post(api_upload_root))
        .route("/api/upload/{share}/", post(api_upload_root))
        .route("/api/upload/{share}/{*path}", post(api_upload))
        .route("/api/move/{share}", post(api_move))
        .route("/api/undo", post(api_undo))
        .route("/zip/{share}", get(zip_root))
        .route("/zip/{share}/", get(zip_root))
        .route("/zip/{share}/{*path}", get(zip_dir))
        .route("/view/{share}/{*path}", get(view))
        .route("/raw/{share}/{*path}", get(raw))
        .route("/trash/{share}", get(trash_page).post(trash_restore))
}

async fn static_js() -> Response {
    let mut res = Response::new(Body::from(APP_JS));
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res
}

async fn static_logo() -> Response {
    let mut res = Response::new(Body::from(LOGO_SVG));
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=86400"));
    res
}

// ─── Utilitaires JSON et droits ───────────────────────────────────────────────

fn reply(status: StatusCode, ok: bool, message: &str) -> Response {
    let mut res = Response::new(Body::from(serde_json::json!({ "ok": ok, "message": message }).to_string()));
    *res.status_mut() = status;
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn fs_error(st: &AppState, e: FsError) -> Response {
    match e {
        FsError::Forbidden => reply(StatusCode::FORBIDDEN, false, &st.t("web.forbidden")),
        FsError::NotFound => reply(StatusCode::NOT_FOUND, false, &st.t("web.not_found")),
        FsError::Conflict => reply(StatusCode::CONFLICT, false, &st.t("web.err_exists")),
        FsError::Invalid => reply(StatusCode::BAD_REQUEST, false, &st.t("web.err_invalid")),
        FsError::Io => reply(StatusCode::INTERNAL_SERVER_ERROR, false, &st.t("web.err_io")),
    }
}

/// Requête d'API authentifiée : identité, session et dossier réel du partage.
struct Api {
    who: Who,
    session: String,
    share: String,
    root: PathBuf,
}

/// Vérifie session, jeton CSRF (en-tête) et droit sur le partage. `write` = droit d'écriture requis.
fn api_ctx(st: &AppState, headers: &HeaderMap, share: &str, write: bool) -> Result<Api, Response> {
    let Some((who, session)) = who(st, headers) else { return Err(reply(StatusCode::UNAUTHORIZED, false, &st.t("web.forbidden"))) };
    if headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) != Some(csrf(&session).as_str()) {
        return Err(reply(StatusCode::FORBIDDEN, false, &st.t("web.forbidden")));
    }
    let cfg = st.config();
    // Les partages de fichiers (sans dossier) n'ont ni envoi ni déplacement.
    let Some(s) = cfg.share(share).filter(|s| !s.is_collection()) else { return Err(reply(StatusCode::NOT_FOUND, false, &st.t("web.not_found"))) };
    let rights = auth::rights_of(&cfg, &who).cloned().unwrap_or_default();
    let right = cfg.effective(&rights, share);
    let allowed = if write { right.can_write() } else { right.can_read() };
    if !allowed {
        return Err(reply(StatusCode::FORBIDDEN, false, &st.t("web.forbidden")));
    }
    Ok(Api { who, session, share: share.to_string(), root: s.path.clone() })
}

// ─── Envoi ────────────────────────────────────────────────────────────────────

async fn api_upload_root(st: St, headers: HeaderMap, UrlPath(share): UrlPath<String>, req: Request) -> Response {
    api_upload(st, headers, UrlPath((share, String::new())), req).await
}

/// Taille et durée maximales de lecture du reste d'un envoi refusé (voir `drain_body`).
const DRAIN_LIMIT: usize = 8 * 1024 * 1024;
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Lit et jette le reste d'un envoi refusé avant de répondre. Sinon le serveur ferme la
/// connexion avec des données non lues : le système la coupe brutalement (RST) et le
/// navigateur affiche une erreur réseau au lieu du message (401, 403, 413…). Lecture
/// bornée en taille et en durée : au-delà, la connexion est fermée comme avant.
async fn drain_body(body: Body) {
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, axum::body::to_bytes(body, DRAIN_LIMIT)).await;
}

/// Même chose pour un envoi déjà ouvert en multipart (champs restants lus et jetés).
async fn drain_multipart(m: &mut Multipart) {
    let read_rest = async {
        let mut total = 0usize;
        while let Ok(Some(mut field)) = m.next_field().await {
            while let Ok(Some(chunk)) = field.chunk().await {
                total += chunk.len();
                if total > DRAIN_LIMIT {
                    return;
                }
            }
        }
    };
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, read_rest).await;
}

/// La requête brute est lue en multipart APRÈS la vérification des droits : un appelant
/// sans session reçoit 401 avant toute analyse de son contenu (le reste est jeté).
async fn api_upload(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>, req: Request) -> Response {
    let ctx = match api_ctx(&st, &headers, &share, true) {
        Ok(c) => c,
        Err(r) => {
            drain_body(req.into_body()).await;
            return r;
        }
    };
    let Ok(mut m) = Multipart::from_request(req, &()).await else { return fs_error(&st, FsError::Invalid) };
    let dir = match files::dir_path(&ctx.root, &rel) {
        Ok(d) => d,
        Err(e) => {
            drain_multipart(&mut m).await;
            return fs_error(&st, e);
        }
    };
    let max = st.config().web.max_upload_bytes();
    let mut saved = Vec::new();
    while let Ok(Some(mut field)) = m.next_field().await {
        if field.file_name().is_none() {
            continue;
        }
        match store_field(&dir, &mut field, max).await {
            Ok(name) => {
                log::info!("Envoi par {} : {}/{}", ctx.who.display(), share, name);
                saved.push(name);
            }
            Err(UploadError::TooBig) => {
                drop(field);
                drain_multipart(&mut m).await;
                let mb = st.config().web.max_upload_mb.to_string();
                return reply(StatusCode::PAYLOAD_TOO_LARGE, false, &st.tf("web.err_too_big", &[("mb", &mb)]));
            }
            Err(UploadError::Forbidden) => {
                drop(field);
                drain_multipart(&mut m).await;
                return fs_error(&st, FsError::Forbidden);
            }
            Err(UploadError::Io) => {
                drop(field);
                drain_multipart(&mut m).await;
                return fs_error(&st, FsError::Io);
            }
        }
    }
    if saved.is_empty() {
        return fs_error(&st, FsError::Invalid);
    }
    reply(StatusCode::OK, true, &saved.join(", "))
}

// ─── Déplacement et annulation ────────────────────────────────────────────────

#[derive(serde::Deserialize)]
struct MoveForm {
    /// Élément à déplacer (chemin relatif dans le partage).
    from: String,
    /// Dossier de destination (chemin relatif, vide = racine du partage).
    to: String,
}

/// Déplace un élément dans un dossier du MÊME partage. Tous les chemins sont revérifiés
/// côté serveur (`files::move_exact`) : jamais de sortie du partage, ni d'écrasement.
async fn api_move(State(st): St, headers: HeaderMap, UrlPath(share): UrlPath<String>, Form(f): Form<MoveForm>) -> Response {
    let ctx = match api_ctx(&st, &headers, &share, true) {
        Ok(c) => c,
        Err(r) => return r,
    };
    // Chemin malformé (`..`, lecteur, caractère de contrôle) : refusé comme une évasion.
    if crate::paths::clean_parts(&f.from).is_err() {
        return fs_error(&st, FsError::Forbidden);
    }
    let Some(name) = files::file_name_of(&f.from) else { return fs_error(&st, FsError::Invalid) };
    if let Err(e) = files::dir_path(&ctx.root, &f.to) {
        return fs_error(&st, e);
    }
    let from = crate::paths::clean_parts(&f.from).map(|p| p.join("/")).unwrap_or_default();
    let to = files::join_rel(&f.to, &name);
    if to == from {
        // Déjà dans ce dossier.
        return fs_error(&st, FsError::Invalid);
    }
    match files::move_exact(&ctx.root, &from, &to) {
        Ok(()) => {
            st.journal.push(&ctx.session, Undo::Move { share: ctx.share.clone(), from_rel: from, to_rel: to.clone() });
            log::info!("Déplacement par {} : {}/{}", ctx.who.display(), share, to);
            reply(StatusCode::OK, true, &st.tf("web.moved", &[("name", &name)]))
        }
        Err(e) => fs_error(&st, e),
    }
}

/// Annule la dernière action de la session (le droit d'écriture est revérifié).
async fn api_undo(State(st): St, headers: HeaderMap) -> Response {
    let Some((who, session)) = who(&st, &headers) else { return reply(StatusCode::UNAUTHORIZED, false, &st.t("web.forbidden")) };
    if headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) != Some(csrf(&session).as_str()) {
        return reply(StatusCode::FORBIDDEN, false, &st.t("web.forbidden"));
    }
    let Some(entry) = st.journal.pop(&session) else { return reply(StatusCode::NOT_FOUND, false, &st.t("web.undo_none")) };
    let cfg = st.config();
    let rights = auth::rights_of(&cfg, &who).cloned().unwrap_or_default();
    let root = match cfg.share(entry.share()).filter(|s| !s.is_collection()) {
        Some(s) if cfg.effective(&rights, entry.share()).can_write() => s.path.clone(),
        _ => return reply(StatusCode::FORBIDDEN, false, &st.t("web.forbidden")),
    };
    let result = match &entry {
        Undo::Move { from_rel, to_rel, .. } => files::move_exact(&root, to_rel, from_rel).map(|_| files::file_name_of(from_rel).unwrap_or_default()),
        Undo::Delete { trash_id, .. } => {
            let name = st.trash.get(trash_id).map(|m| m.name).unwrap_or_default();
            st.trash.restore(trash_id, &root).map(|_| name)
        }
    };
    match result {
        Ok(name) => {
            log::info!("Annulation par {} : {}/{}", who.display(), entry.share(), name);
            reply(StatusCode::OK, true, &st.tf("web.undo_done", &[("name", &name)]))
        }
        Err(e) => fs_error(&st, e),
    }
}

// ─── Archive zip ──────────────────────────────────────────────────────────────

async fn zip_root(st: St, headers: HeaderMap, UrlPath(share): UrlPath<String>) -> Response {
    zip_dir(st, headers, UrlPath((share, String::new()))).await
}

/// Télécharge un dossier en archive zip, en flux. Taille et nombre d'éléments limités
/// (réglages de l'application) : au-delà, refus clair avant tout envoi.
async fn zip_dir(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>) -> Response {
    let (who, _, _, path) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !path.is_dir() {
        return not_found(&st);
    }
    let web = st.config().web;
    let top = path.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| share.clone());
    let (p, t, max_bytes, max_entries) = (path.clone(), top.clone(), web.zip_max_bytes(), web.zip_max_entries());
    let entries = tokio::task::spawn_blocking(move || zipstream::collect(&p, &t, max_bytes, max_entries)).await;
    let entries = match entries {
        Ok(Ok(e)) => e,
        Ok(Err(err)) => {
            let text = match err {
                ZipError::TooLarge => st.tf("web.err_zip_size", &[("mb", &web.zip_max_mb.to_string())]),
                ZipError::TooMany => st.tf("web.err_zip_count", &[("count", &web.zip_max_entries.to_string())]),
                ZipError::Io => return forbidden(&st),
            };
            let body = format!("<h1>{}</h1><p class=\"err\">{}</p><p><a href=\"{}\">{}</a></p>", esc(&st.t("web.download")), esc(&text), back_url(&share, &rel), esc(&st.t("web.back")));
            return (StatusCode::PAYLOAD_TOO_LARGE, page(&st, &st.t("web.download"), &body)).into_response();
        }
        Err(_) => return forbidden(&st),
    };
    log::info!("Archive zip par {} : {}/{}", who.display(), share, rel);
    let mut res = Response::new(zipstream::stream(entries));
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    if let Ok(v) = HeaderValue::from_str(&super::web::attachment_header(&format!("{top}.zip"))) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    res
}

// ─── Aperçu ───────────────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
struct ViewQuery {
    mode: Option<String>,
}

/// Lit au plus `TEXT_MAX` octets d'un fichier ; renvoie le texte et `true` si tronqué.
async fn read_text(path: &std::path::Path) -> Option<(Option<String>, bool)> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut buf = Vec::new();
    file.take(preview::TEXT_MAX + 1).read_to_end(&mut buf).await.ok()?;
    let truncated = buf.len() as u64 > preview::TEXT_MAX;
    buf.truncate(preview::TEXT_MAX as usize);
    if preview::looks_binary(&buf) {
        return Some((None, truncated));
    }
    Some((Some(String::from_utf8_lossy(&buf).into_owned()), truncated))
}

/// Page d'aperçu : le contenu est soit un élément média pointant vers `/raw/`, soit du
/// texte échappé, soit du Markdown rendu puis assaini (voir `preview::render_markdown`).
async fn view(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>, Query(q): Query<ViewQuery>) -> Response {
    let (_, _, _, path) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if path.is_dir() {
        return Redirect::to(&back_url(&share, &rel)).into_response();
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some(kind) = preview::kind_of(&name) else { return Redirect::to(&route("files", &share, &rel)).into_response() };
    let raw = esc(&route("raw", &share, &rel));
    let view_url = route("view", &share, &rel);
    let mut toggle = String::new();
    let content = match kind {
        Kind::Image => format!("<img class=\"pv\" src=\"{raw}\" alt=\"{}\">", esc(&name)),
        Kind::Video => format!("<video class=\"pv\" controls preload=\"metadata\" src=\"{raw}\"></video>"),
        Kind::Audio => format!("<audio class=\"pv\" controls preload=\"metadata\" src=\"{raw}\"></audio>"),
        Kind::Pdf => format!("<iframe class=\"pv\" src=\"{raw}\" title=\"{}\"></iframe>", esc(&name)),
        Kind::Text | Kind::Markdown => {
            let as_markdown = kind == Kind::Markdown && q.mode.as_deref() != Some("raw");
            if kind == Kind::Markdown {
                toggle = if as_markdown {
                    format!("<a class=\"btn\" href=\"{}?mode=raw\">{}</a>", esc(&view_url), esc(&st.t("web.plain_text")))
                } else {
                    format!("<a class=\"btn\" href=\"{}\">{}</a>", esc(&view_url), esc(&st.t("web.rendered")))
                };
            }
            match read_text(&path).await {
                Some((Some(text), truncated)) => {
                    let note = if truncated { format!("<p class=\"muted\">{}</p>", esc(&st.t("web.truncated"))) } else { String::new() };
                    if as_markdown {
                        format!("{note}<div class=\"card md\">{}</div>", preview::render_markdown(&text))
                    } else {
                        format!("{note}<pre class=\"txt\">{}</pre>", esc(&text))
                    }
                }
                Some((None, _)) => format!("<p class=\"muted\">{}</p>", esc(&st.t("web.not_text"))),
                None => return forbidden(&st),
            }
        }
    };
    let body = format!(
        "<div class=\"top\"><div><h1>{}</h1></div><div class=\"bar\"><a class=\"btn\" href=\"{}\">&larr; {}</a><a class=\"btn\" href=\"{}\">{}</a>{toggle}</div></div>{content}",
        esc(&name),
        back_url(&share, &files::parent_rel(&rel)),
        esc(&st.t("web.back")),
        esc(&route("files", &share, &rel)),
        esc(&st.t("web.download")),
    );
    page_with(&st, &name, &body, "", false).into_response()
}

/// Contenu brut pour l'aperçu (image, audio, vidéo, PDF, texte). Types de contenu fixés
/// par une liste blanche, `nosniff`, et pour tout sauf le PDF `Content-Security-Policy: sandbox`
/// (aucun script ne peut s'exécuter, même si le fichier est ouvert directement).
async fn raw(State(st): St, headers: HeaderMap, UrlPath((share, rel)): UrlPath<(String, String)>) -> Response {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let (_, _, _, path) = match access(&st, &headers, &share, &rel, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some(content_type) = preview::content_type(&name).filter(|_| path.is_file()) else { return not_found(&st) };
    let Ok(mut file) = tokio::fs::File::open(&path).await else { return forbidden(&st) };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let range = preview::parse_range(headers.get(header::RANGE).and_then(|v| v.to_str().ok()), len);
    let (status, start, count) = match range {
        RangeReq::Full => (StatusCode::OK, 0, len),
        RangeReq::Partial(s, e) => (StatusCode::PARTIAL_CONTENT, s, e - s + 1),
        RangeReq::Unsatisfiable => {
            let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                res.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return res;
        }
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return forbidden(&st);
    }
    let mut res = Response::new(Body::from_stream(tokio_util::io::ReaderStream::new(file.take(count))));
    *res.status_mut() = status;
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    if status == StatusCode::PARTIAL_CONTENT {
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{len}", start + count - 1)) {
            h.insert(header::CONTENT_RANGE, v);
        }
    }
    // Encadrable seulement par nos propres pages (l'aperçu PDF est un cadre de la même origine).
    h.insert("x-frame-options", HeaderValue::from_static("SAMEORIGIN"));
    let csp = if preview::needs_sandbox(&name) { "sandbox; frame-ancestors 'self'" } else { "frame-ancestors 'self'" };
    h.insert("content-security-policy", HeaderValue::from_static(csp));
    res
}

// ─── Corbeille ────────────────────────────────────────────────────────────────

/// Date lisible (UTC) d'un nombre de secondes Unix : `AAAA-MM-JJ HH:MM`.
pub fn format_utc(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Jour civil depuis l'époque (algorithme de H. Hinnant).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

/// Droit d'écriture sur un partage de dossier pour la page de corbeille.
fn trash_access(st: &AppState, headers: &HeaderMap, share: &str) -> Result<(Who, String, PathBuf), Response> {
    let Some((who, session)) = who(st, headers) else { return Err(Redirect::to("/").into_response()) };
    let cfg = st.config();
    let Some(s) = cfg.share(share).filter(|s| !s.is_collection()) else { return Err(not_found(st)) };
    let rights = auth::rights_of(&cfg, &who).cloned().unwrap_or_default();
    if cfg.effective(&rights, share) != Right::ReadWrite {
        return Err(forbidden(st));
    }
    Ok((who, session, s.path.clone()))
}

async fn trash_page(State(st): St, headers: HeaderMap, UrlPath(share): UrlPath<String>) -> Response {
    let (_, session, _) = match trash_access(&st, &headers, &share) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let token = csrf(&session);
    let mut rows = String::new();
    for (id, m) in st.trash.list(&share) {
        rows.push_str(&format!(
            "<tr><td>{}{}</td><td class=\"muted\">{}</td><td class=\"muted\">{} - {}</td><td><form class=\"inline\" method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button>{}</button></form></td></tr>",
            if m.is_dir { "&#128193; " } else { "" },
            esc(&m.name),
            esc(&m.rel),
            esc(&format_utc(m.deleted_at)),
            esc(&m.user),
            esc(&route("trash", &share, "")),
            esc(&id),
            esc(&st.t("web.restore"))
        ));
    }
    if rows.is_empty() {
        rows = format!("<tr><td class=\"muted\">{}</td></tr>", esc(&st.t("web.trash_empty")));
    }
    let days = st.config().web.trash_days;
    let help = if days == 0 { st.t("web.trash_help_forever") } else { st.tf("web.trash_help", &[("days", &days.to_string())]) };
    let body = format!(
        "<div class=\"muted\"><a href=\"/\">{}</a> / <a href=\"{}/\">{}</a></div><h1>{}</h1><p class=\"muted\">{}</p><div class=\"card\"><table>{rows}</table></div>",
        esc(&st.t("web.shares")),
        esc(&route("files", &share, "")),
        esc(&share),
        esc(&st.t("web.trash")),
        esc(&help)
    );
    page(&st, &st.t("web.trash"), &body).into_response()
}

#[derive(serde::Deserialize)]
struct RestoreForm {
    csrf: String,
    id: String,
}

async fn trash_restore(State(st): St, headers: HeaderMap, UrlPath(share): UrlPath<String>, Form(f): Form<RestoreForm>) -> Response {
    let (who, session, root) = match trash_access(&st, &headers, &share) {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Un élément d'un autre partage ne se restaure pas depuis celui-ci.
    if f.csrf != csrf(&session) || st.trash.get(&f.id).is_none_or(|m| m.share != share) {
        return forbidden(&st);
    }
    match st.trash.restore(&f.id, &root) {
        Ok(rel) => log::info!("Restauration par {} : {}/{}", who.display(), share, rel),
        Err(_) => return forbidden(&st),
    }
    Redirect::to(&route("trash", &share, "")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_formatted_in_utc() {
        assert_eq!(format_utc(0), "1970-01-01 00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13");
        assert_eq!(format_utc(951_782_400 + 3600 * 5 + 60 * 7), "2000-02-29 05:07");
    }

    #[test]
    fn script_is_embedded_without_inline_dependencies() {
        assert!(APP_JS.contains("X-CSRF-Token") && APP_JS.contains("/api/undo"));
        assert!(!APP_JS.contains("eval(") && !APP_JS.contains("innerHTML"));
    }
}
