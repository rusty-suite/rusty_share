//! Espace compte de la vue web (standard des serveurs Rusty Suite, voir `rusty_server::profile`,
//! `totp` et `notify`, comme rusty_checklist_server) : page « Mon compte » (image de profil,
//! e-mail, mot de passe, double authentification, réglages des notifications), second pas de
//! connexion par code temporaire, cloche de notifications.
//!
//! Réservé aux comptes : une session ouverte par clé d'accès n'a pas d'espace compte.

use super::web::{csrf, esc, forbidden, page, who, AppState, St};
use crate::auth::Who;
use axum::extract::{Form, Multipart, Path as UrlPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use rusty_server::profile::Profiles;
use serde::Deserialize;

/// Types de notifications de ce programme (réglables dans « Mon compte »).
pub const KINDS: [&str; 1] = ["admin"];
/// Durée de validité du second pas de connexion (secondes).
const PENDING_SECS: u64 = 300;

/// Compte de la session (pas une clé d'accès).
fn account_of(st: &AppState, headers: &HeaderMap) -> Option<(String, String)> {
    match who(st, headers)? {
        (Who::User { name, .. }, session) => Some((name, session)),
        _ => None,
    }
}

// ─── Notifications ──────────────────────────────────────────────────────────

/// Envoie une notification à un compte (si ce type n'est pas coupé dans son profil).
pub fn notify(st: &AppState, account: &str, kind: &str, text: &str, link: &str) {
    let wanted = st.profiles.read().map(|p| p.get(account).wants(kind)).unwrap_or(true);
    let Ok(mut notes) = st.notes.lock() else { return };
    if notes.push(account, kind, text, link, rusty_server::totp::now(), wanted).is_some() {
        if let Err(e) = notes.save(&st.data_dir) {
            log::warn!("Notifications non enregistrées : {e}");
        }
    }
}

/// Compte supprimé : profil, image et notifications retirés.
pub fn account_removed(st: &AppState, name: &str) {
    if let Ok(mut p) = st.profiles.write() {
        p.remove(&st.data_dir, name);
        let _ = p.save(&st.data_dir);
    }
    if let Ok(mut n) = st.notes.lock() {
        n.clear(name);
        let _ = n.save(&st.data_dir);
    }
}

pub async fn api_notifications(State(st): St, headers: HeaderMap) -> Response {
    let Some((name, _)) = account_of(&st, &headers) else { return StatusCode::UNAUTHORIZED.into_response() };
    Json(st.notes.lock().map(|n| n.feed(&name)).unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct ReadReq {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    all: bool,
}

pub async fn api_notifications_read(State(st): St, headers: HeaderMap, Json(r): Json<ReadReq>) -> Response {
    let Some((name, session)) = account_of(&st, &headers) else { return StatusCode::UNAUTHORIZED.into_response() };
    if headers.get("x-csrf").and_then(|v| v.to_str().ok()) != Some(csrf(&session).as_str()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Ok(mut n) = st.notes.lock() {
        n.mark_read(&name, if r.all { None } else { r.id });
        let _ = n.save(&st.data_dir);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Cloche et lien « Mon compte » pour la barre du haut (avec le jeton anti-CSRF lu par le script).
pub fn bar_html(st: &AppState, name: &str, session: &str) -> String {
    let avatar = if Profiles::avatar(&st.data_dir, name).is_some() { format!("<img class=\"avatar\" src=\"/account/avatar/{}\" alt=\"\">", super::web::enc(name)) } else { String::new() };
    format!(
        "<meta name=\"csrf\" content=\"{csrf}\">{bell} <a class=\"account-link\" href=\"/account\">{avatar}{label}</a> ",
        csrf = csrf(session),
        bell = rusty_server::notify::bell_html((&st.t("bell.title"), &st.t("bell.mark_all"), &st.t("bell.settings"), &st.t("bell.empty")), "/account#notifications"),
        label = esc(&st.t("account.title")),
    )
}

// ─── Connexion en deux étapes ───────────────────────────────────────────────

/// Mot de passe accepté : double authentification active → page du code (jeton de 5 min),
/// la session n'est créée qu'après. Sinon `None`.
pub fn second_step(st: &AppState, w: &Who) -> Option<Response> {
    let Who::User { name, .. } = w else { return None };
    st.profiles.read().ok()?.get(name).totp.as_ref()?;
    let token = crate::auth::random_token();
    if let Ok(mut p) = st.pending_logins.lock() {
        let now = rusty_server::totp::now();
        p.retain(|_, (_, at)| now.saturating_sub(*at) < PENDING_SECS);
        p.insert(token.clone(), (w.clone(), now));
    }
    Some(code_page(st, &token, None).into_response())
}

fn code_page(st: &AppState, token: &str, error: Option<&str>) -> axum::response::Html<String> {
    let err = error.map(|e| format!("<p class=\"err\">{}</p>", esc(e))).unwrap_or_default();
    page(
        st,
        &st.t("web.totp_title"),
        &format!(
            "<h1>Rusty Share</h1><div class=\"card\"><form method=\"post\" action=\"/login/code\" autocomplete=\"off\">{err}<p>{help}</p>\
             <input type=\"hidden\" name=\"token\" value=\"{token}\"><input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"7\" required autofocus placeholder=\"{code}\"> <button>{go}</button></form></div>",
            help = esc(&st.t("web.totp_help")),
            code = esc(&st.t("web.totp_code")),
            go = esc(&st.t("web.login")),
            token = esc(token),
        ),
    )
}

#[derive(Deserialize)]
pub struct CodeForm {
    token: String,
    code: String,
}

pub async fn login_code(State(st): St, axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>, Form(f): Form<CodeForm>) -> Response {
    let ip = addr.ip();
    if st.sessions.locked(ip) {
        return (StatusCode::TOO_MANY_REQUESTS, code_page(&st, &f.token, Some(&st.t("web.locked")))).into_response();
    }
    let now = rusty_server::totp::now();
    let pending = st.pending_logins.lock().ok().and_then(|p| p.get(&f.token).filter(|(_, at)| now.saturating_sub(*at) < PENDING_SECS).map(|(w, _)| w.clone()));
    let Some(w) = pending else { return Redirect::to("/").into_response() };
    let name = w.display().to_string();
    let accepted = st.profiles.write().ok().and_then(|mut profiles| {
        let p = profiles.get(&name);
        let step = rusty_server::totp::verify(p.totp.as_deref()?, &f.code, now, p.totp_last)?;
        profiles.update(&name, |x| x.totp_last = Some(step));
        let _ = profiles.save(&st.data_dir);
        Some(())
    });
    if accepted.is_none() {
        st.sessions.failed(ip);
        log::warn!("Code de double authentification refusé depuis {ip}");
        return (StatusCode::UNAUTHORIZED, code_page(&st, &f.token, Some(&st.t("web.totp_failed")))).into_response();
    }
    if let Ok(mut p) = st.pending_logins.lock() {
        p.remove(&f.token);
    }
    st.sessions.succeeded(ip);
    super::web::open_session(&st, w)
}

// ─── Page « Mon compte » ────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AccountQuery {
    ok: String,
    err: String,
    setup: String,
}

fn qr_svg(data: &str) -> String {
    qrcode::QrCode::new(data.as_bytes()).map(|c| c.render::<qrcode::render::svg::Color>().min_dimensions(180, 180).quiet_zone(true).build()).unwrap_or_default()
}

pub async fn account_page(State(st): St, headers: HeaderMap, Query(q): Query<AccountQuery>) -> Response {
    let Some((name, session)) = account_of(&st, &headers) else { return forbidden(&st) };
    let c = csrf(&session);
    let profile = st.profiles.read().map(|p| p.get(&name)).unwrap_or_default();
    let has_avatar = Profiles::avatar(&st.data_dir, &name).is_some();
    let hidden = |op: &str| format!("<input type=\"hidden\" name=\"csrf\" value=\"{c}\"><input type=\"hidden\" name=\"op\" value=\"{op}\">");
    let mut body = format!("<div class=\"top\"><div><h1>{}</h1><div class=\"muted\">{}</div></div><div><a href=\"/\">{}</a></div></div>", esc(&st.t("account.title")), esc(&st.t("account.intro")), esc(&st.t("web.back")));
    if !q.err.is_empty() {
        let code: String = q.err.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        body.push_str(&format!("<p class=\"err\">{}</p>", esc(&st.t(&format!("account.err_{code}")))));
    } else if !q.ok.is_empty() {
        body.push_str(&format!("<p class=\"muted\">{}</p>", esc(&st.t("account.saved"))));
    }
    // Image de profil : zone du kit (image actuelle, bouton, glisser-déposer, envoi immédiat).
    let avatar_texts = rusty_server::profile::AvatarTexts { pick: &st.t("account.avatar_pick"), hint: &st.t("account.avatar_hint"), ok: &st.t("account.avatar_saved"), err_type: &st.t("account.err_avatar"), err_size: &st.t("account.err_avatar_size") };
    let zone = rusty_server::profile::avatar_drop_html("/account/avatar", &format!("/account/avatar/{}", super::web::enc(&name)), has_avatar, &c, &avatar_texts);
    let remove = if has_avatar { format!(" <form class=\"inline\" method=\"post\" action=\"/account\">{}<button class=\"alt\">{}</button></form>", hidden("avatar_remove"), esc(&st.t("account.avatar_remove"))) } else { String::new() };
    body.push_str(&format!(
        "<div class=\"card\"><h2>{title}</h2>{zone}<p>{remove}</p></div><script src=\"/static/avatar.js\" defer></script>",
        title = esc(&st.t("account.avatar")),
    ));
    body.push_str(&format!(
        "<div class=\"card\"><h2>{title}</h2><form method=\"post\" action=\"/account\">{h}<input type=\"email\" name=\"email\" value=\"{v}\" maxlength=\"254\"> <button>{save}</button></form><p class=\"muted\">{help}</p></div>",
        title = esc(&st.t("account.email")),
        h = hidden("email"),
        v = esc(&profile.email),
        save = esc(&st.t("account.save")),
        help = esc(&st.t("account.email_help")),
    ));
    body.push_str(&format!(
        "<div class=\"card\"><h2>{title}</h2><form method=\"post\" action=\"/account\">{h}<input type=\"password\" name=\"current\" autocomplete=\"current-password\" required placeholder=\"{cur}\"> <input type=\"password\" name=\"password\" autocomplete=\"new-password\" minlength=\"{min}\" required placeholder=\"{new}\"> <button>{save}</button></form></div>",
        title = esc(&st.t("account.password")),
        h = hidden("password"),
        cur = esc(&st.t("account.password_current")),
        new = esc(&st.t("account.password_new").replace("{n}", &crate::auth::MIN_PASSWORD.to_string())),
        min = crate::auth::MIN_PASSWORD,
        save = esc(&st.t("account.save")),
    ));
    let totp = if profile.totp.is_some() {
        format!(
            "<p>{on}</p><form method=\"post\" action=\"/account\">{h}<input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"7\" required placeholder=\"{code}\"> <button class=\"alt\">{off}</button></form>",
            on = esc(&st.t("account.totp_on_text")),
            h = hidden("totp_off"),
            code = esc(&st.t("account.totp_code")),
            off = esc(&st.t("account.totp_disable")),
        )
    } else if rusty_server::totp::base32_decode(&q.setup).is_some_and(|b| b.len() == 20) {
        let uri = rusty_server::totp::otpauth_uri("Rusty Share", &name, &q.setup);
        format!(
            "<p class=\"muted\">{scan}</p><div class=\"qr\">{qr}</div><p class=\"muted\">{sl} <code>{secret}</code></p><form method=\"post\" action=\"/account\">{h}<input type=\"hidden\" name=\"secret\" value=\"{secret}\"><input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"7\" required placeholder=\"{code}\"> <button>{enable}</button></form>",
            scan = esc(&st.t("account.totp_scan")),
            qr = qr_svg(&uri),
            sl = esc(&st.t("account.totp_secret")),
            secret = esc(&q.setup),
            h = hidden("totp_on"),
            code = esc(&st.t("account.totp_code")),
            enable = esc(&st.t("account.totp_enable")),
        )
    } else {
        format!(
            "<p class=\"muted\">{off}</p><a class=\"btn\" href=\"/account?setup={secret}#totp\">{enable}</a>",
            off = esc(&st.t("account.totp_off_text")),
            secret = rusty_server::totp::new_secret(),
            enable = esc(&st.t("account.totp_enable")),
        )
    };
    body.push_str(&format!("<div class=\"card\" id=\"totp\"><h2>{}</h2>{totp}</div>", esc(&st.t("account.totp"))));
    let boxes: String = KINDS.iter().map(|k| format!("<label><input type=\"checkbox\" name=\"kind_{k}\"{c}> {l}</label> ", c = if profile.wants(k) { " checked" } else { "" }, l = esc(&st.t(&format!("account.kind_{k}"))))).collect();
    body.push_str(&format!(
        "<div class=\"card\" id=\"notifications\"><h2>{title}</h2><form method=\"post\" action=\"/account\">{h}{boxes}<button>{save}</button></form></div>",
        title = esc(&st.t("account.notifications")),
        h = hidden("notify"),
        save = esc(&st.t("account.save")),
    ));
    page(&st, &st.t("account.title"), &body).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AccountForm {
    csrf: String,
    op: String,
    email: String,
    current: String,
    password: String,
    secret: String,
    code: String,
    kind_admin: String,
}

pub async fn account_form(State(st): St, headers: HeaderMap, Form(f): Form<AccountForm>) -> Response {
    let Some((name, session)) = account_of(&st, &headers) else { return forbidden(&st) };
    if f.csrf != csrf(&session) {
        return forbidden(&st);
    }
    let result: Result<(), &str> = (|| match f.op.as_str() {
        "email" => {
            if !rusty_server::profile::valid_email(&f.email) {
                return Err("email");
            }
            save_profile(&st, &name, |p| p.email = f.email.trim().to_string())
        }
        "password" => {
            let mut cfg = st.cfg.write().map_err(|_| "io")?;
            let acc = cfg.accounts.iter_mut().find(|a| a.user == name).ok_or("io")?;
            if !crate::auth::verify_password(&f.current, &acc.password_hash) {
                return Err("password_current");
            }
            if f.password.chars().count() < crate::auth::MIN_PASSWORD {
                return Err("password");
            }
            acc.password_hash = crate::auth::hash_password(&f.password).map_err(|_| "io")?;
            cfg.save(&st.data_dir).map_err(|_| "io")?;
            log::info!("{name} a changé son mot de passe");
            Ok(())
        }
        "totp_on" => {
            let step = rusty_server::totp::verify(&f.secret, &f.code, rusty_server::totp::now(), None).ok_or("code")?;
            log::info!("{name} a activé la double authentification");
            save_profile(&st, &name, |p| {
                p.totp = Some(f.secret.trim().to_string());
                p.totp_last = Some(step);
            })
        }
        "totp_off" => {
            let p = st.profiles.read().map(|p| p.get(&name)).unwrap_or_default();
            let secret = p.totp.ok_or("code")?;
            rusty_server::totp::verify(&secret, &f.code, rusty_server::totp::now(), p.totp_last).ok_or("code")?;
            log::info!("{name} a désactivé la double authentification");
            save_profile(&st, &name, |p| {
                p.totp = None;
                p.totp_last = None;
            })
        }
        "notify" => save_profile(&st, &name, |p| p.set_wanted("admin", !f.kind_admin.is_empty())),
        "avatar_remove" => {
            Profiles::clear_avatar(&st.data_dir, &name);
            Ok(())
        }
        _ => Err("io"),
    })();
    match result {
        Ok(()) => Redirect::to("/account?ok=1").into_response(),
        Err(code) => Redirect::to(&format!("/account?err={code}")).into_response(),
    }
}

fn save_profile(st: &AppState, who: &str, f: impl FnOnce(&mut rusty_server::profile::Profile)) -> Result<(), &'static str> {
    let mut p = st.profiles.write().map_err(|_| "io")?;
    p.update(who, f);
    p.save(&st.data_dir).map_err(|_| "io")
}

pub async fn avatar_upload(State(st): St, headers: HeaderMap, mut form: Multipart) -> Response {
    let Some((name, session)) = account_of(&st, &headers) else { return forbidden(&st) };
    let (mut token, mut image) = (String::new(), Vec::new());
    while let Ok(Some(field)) = form.next_field().await {
        match field.name() {
            Some("csrf") => token = field.text().await.unwrap_or_default(),
            Some("image") => image = field.bytes().await.map(|b| b.to_vec()).unwrap_or_default(),
            _ => {}
        }
    }
    if token != csrf(&session) {
        return forbidden(&st);
    }
    match Profiles::set_avatar(&st.data_dir, &name, &image) {
        Ok(()) => Redirect::to("/account?ok=1").into_response(),
        Err(_) => Redirect::to("/account?err=avatar").into_response(),
    }
}

pub async fn avatar(State(st): St, headers: HeaderMap, UrlPath(name): UrlPath<String>) -> Response {
    if who(&st, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match Profiles::avatar(&st.data_dir, &name).and_then(|(p, ext)| std::fs::read(p).ok().map(|b| (b, ext))) {
        Some((bytes, ext)) => ([(header::CONTENT_TYPE, rusty_server::profile::image_mime(ext)), (header::CACHE_CONTROL, "private, max-age=300")], bytes).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
