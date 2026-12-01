//! Relais de licences côté serveur (voir `crate::licenses`) :
//! - page « Licences » : l'utilisateur autorisé demande un poste (« Monter sur ma machine »),
//!   voit sa place dans la file et libère son poste ;
//! - tunnel `GET /licenses/tunnel/<jeton>` (mise à niveau HTTP) : relie l'assistant client
//!   au serveur de licences du fabricant, seulement pendant que le poste est attribué ;
//! - administration `/admin/licenses` : file, postes occupés, temps moyens, et bouton
//!   « Terminer » pour débloquer une session.
//!
//! Sécurité : comptes seulement (jamais les clés d'accès), droit par licence, jeton CSRF
//! sur chaque action, jeton de tunnel aléatoire (jamais journalisé), et le tunnel ne mène
//! qu'à l'adresse configurée dans l'application de bureau.

use super::web::{csrf, esc, forbidden, page, who, AppState, St};
use crate::auth::{self, Who};
use crate::licenses::{self, human_secs, EndReason, License, MountState};
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/licenses", get(user_page))
        .route("/licenses/mount", post(mount))
        .route("/licenses/release", post(release))
        .route("/licenses/state/{token}", get(state))
        .route("/licenses/release/{token}", post(release_token))
        .route("/licenses/tunnel/{token}", get(tunnel))
        .route("/admin/licenses", get(admin_page).post(admin_post))
}

/// Entretien de la file (inactivité, durée maximale) : toutes les 5 s tant que le serveur tourne.
pub fn spawn_maintenance(cfg: Arc<std::sync::RwLock<crate::config::Config>>, broker: Arc<licenses::Broker>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let list = cfg.read().map(|c| c.licenses.clone()).unwrap_or_default();
            broker.tick(&list, Instant::now());
        }
    });
}

/// Compte connecté (les clés d'accès n'ont pas accès aux licences).
fn account(st: &AppState, headers: &HeaderMap) -> Option<(String, String)> {
    match who(st, headers)? {
        (Who::User { name, .. }, session) => Some((name, session)),
        (Who::Key { .. }, _) => None,
    }
}

fn state_text(st: &AppState, s: &MountState) -> String {
    match s {
        MountState::Active => st.t("licenses.state_active"),
        MountState::Queued { position } => st.tf("licenses.state_queued", &[("position", &position.to_string())]),
        MountState::Ended { reason } => st.t(reason.key()),
    }
}

// ─── Page utilisateur ─────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
struct MountQuery {
    /// Demande en cours affichée avec son lien (après « Monter sur ma machine »).
    id: Option<u64>,
}

async fn user_page(State(st): St, headers: HeaderMap, Query(q): Query<MountQuery>) -> Response {
    let Some((user, session)) = account(&st, &headers) else { return Redirect::to("/").into_response() };
    let cfg = st.config();
    let token = csrf(&session);
    let broker = st.licenses.clone();
    let now = Instant::now();
    let mine: Vec<_> = broker.view(now).into_iter().filter(|m| m.user == user).collect();
    let mut rows = String::new();
    for lic in cfg.licenses.iter().filter(|l| l.allows(&user)) {
        let current = mine.iter().find(|m| m.license == lic.name);
        let (status, action) = match current {
            Some(m) => (
                state_text(&st, &m.state),
                format!(
                    "<a class=\"btn\" href=\"/licenses?id={}\">{}</a> <form class=\"inline\" method=\"post\" action=\"/licenses/release\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"alt\">{}</button></form>",
                    m.id,
                    esc(&st.t("licenses.open_helper")),
                    m.id,
                    esc(&st.t("licenses.release"))
                ),
            ),
            None => (
                st.t("licenses.state_free"),
                format!(
                    "<form class=\"inline\" method=\"post\" action=\"/licenses/mount\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"name\" value=\"{}\"><button>{}</button></form>",
                    esc(&lic.name),
                    esc(&st.t("licenses.mount"))
                ),
            ),
        };
        rows.push_str(&format!(
            "<tr><td><b>{}</b><div class=\"muted\">{}</div></td><td>{}</td><td>{action}</td></tr>",
            esc(&lic.name),
            esc(&st.tf("licenses.seats_line", &[("vendor", &st.t(lic.vendor.key())), ("seats", &lic.seats.to_string())])),
            esc(&status)
        ));
    }
    if rows.is_empty() {
        rows = format!("<tr><td class=\"muted\">{}</td></tr>", esc(&st.t("licenses.none_for_you")));
    }
    // Demande affichée : lien vers l'assistant client (ouvert d'un clic), état rafraîchi.
    let detail = q.id.and_then(|id| broker.token_for(id, &user)).map(|(license, tok)| {
        // Port local côté client : celui du serveur de licences (le logiciel l'attend là).
        let port = cfg.license(&license).map(|l| l.port).unwrap_or(0);
        let base = format!("{}://{}/", if st.https { "https" } else { "http" }, headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("localhost"));
        let link = licenses::mount_link(&base, &license, &tok, port, st.fingerprint.as_deref());
        format!(
            "<meta http-equiv=\"refresh\" content=\"10\"><div class=\"card\"><b>{}</b><p>{}</p><p><a class=\"btn\" href=\"{}\">{}</a></p><p class=\"muted\">{}</p></div>",
            esc(&st.tf("licenses.helper_title", &[("name", &license)])),
            esc(&st.tf("licenses.helper_text", &[("port", &port.to_string())])),
            esc(&link),
            esc(&st.t("licenses.open_helper")),
            esc(&st.t("licenses.helper_missing"))
        )
    });
    let admin = if auth::is_admin_now(&cfg, &Who::User { name: user.clone(), admin: false }) {
        format!(" <a href=\"/admin/licenses\">{}</a>", esc(&st.t("licenses.admin_title")))
    } else {
        String::new()
    };
    let body = format!(
        "<div class=\"top\"><div><h1>{}</h1><div class=\"muted\">{}</div></div><div><a href=\"/\">{}</a>{admin}</div></div>{}<div class=\"card\"><table>{rows}</table></div>",
        esc(&st.t("licenses.title")),
        esc(&st.t("licenses.intro")),
        esc(&st.t("web.back")),
        detail.unwrap_or_default()
    );
    page(&st, &st.t("licenses.title"), &body).into_response()
}

async fn mount(State(st): St, headers: HeaderMap, ConnectInfo(addr): ConnectInfo<SocketAddr>, Form(form): Form<HashMap<String, String>>) -> Response {
    let Some((user, session)) = account(&st, &headers) else { return forbidden(&st) };
    if form.get("csrf").map(String::as_str) != Some(csrf(&session).as_str()) {
        return forbidden(&st);
    }
    let cfg = st.config();
    let Some(lic) = form.get("name").and_then(|n| cfg.license(n)).filter(|l| l.allows(&user)) else {
        log::warn!("Licence refusée à {user} (pas autorisé)");
        return forbidden(&st);
    };
    let (id, _) = st.licenses.request(lic, &user, &addr.ip().to_string(), auth::random_token(), Instant::now());
    log::info!("Licence {} demandée par {user} depuis {}", lic.name, addr.ip());
    Redirect::to(&format!("/licenses?id={id}")).into_response()
}

async fn release(State(st): St, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let Some((user, session)) = account(&st, &headers) else { return forbidden(&st) };
    if form.get("csrf").map(String::as_str) != Some(csrf(&session).as_str()) {
        return forbidden(&st);
    }
    let broker = st.licenses.clone();
    let Some(id) = form.get("id").and_then(|i| i.parse::<u64>().ok()).filter(|id| broker.token_for(*id, &user).is_some()) else {
        return forbidden(&st);
    };
    broker.end(id, EndReason::Released, &st.config().licenses, Instant::now());
    Redirect::to("/licenses").into_response()
}

// ─── Assistant client (jeton du lien) ─────────────────────────────────────────

#[derive(serde::Serialize)]
struct StateReply {
    license: String,
    #[serde(flatten)]
    state: MountState,
}

async fn state(State(st): St, Path(token): Path<String>) -> Response {
    match st.licenses.state(&token) {
        Some((license, state)) => Json(StateReply { license, state }).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn release_token(State(st): St, Path(token): Path<String>) -> Response {
    if st.licenses.release(&token, &st.config().licenses, Instant::now()) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// Tunnel : mise à niveau HTTP (`Upgrade: rusty-license`), puis octets bruts dans les deux
/// sens entre l'assistant client et le serveur de licences du fabricant.
async fn tunnel(State(st): St, Path(token): Path<String>, mut req: Request) -> Response {
    let broker = st.licenses.clone();
    let now = Instant::now();
    let Some((generation, name)) = broker.open_connection(&token, now) else {
        // En file d'attente, terminé ou jeton inconnu : pas de tunnel.
        return StatusCode::LOCKED.into_response();
    };
    let target = st.config().license(&name).map(|l| (l.host.clone(), l.port));
    let Some((host, port)) = target.filter(|(_, p)| *p != 0) else {
        broker.close_connection(&token, now);
        return StatusCode::NOT_FOUND.into_response();
    };
    let started = Instant::now();
    let upstream = match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(s)) => s,
        _ => {
            log::warn!("Licence {name} : serveur de licences injoignable ({host}:{port})");
            broker.close_connection(&token, Instant::now());
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    broker.record_connect(&name, started.elapsed());
    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        if let Ok(upgraded) = on_upgrade.await {
            let mut client = hyper_util::rt::TokioIo::new(upgraded);
            let mut upstream = upstream;
            // Session terminée (libérée, inactive, tuée) : la connexion est coupée au plus
            // tard une seconde après.
            let watch = async {
                let mut t = tokio::time::interval(Duration::from_secs(1));
                loop {
                    t.tick().await;
                    if !broker.still_valid(&token, generation) {
                        break;
                    }
                }
            };
            tokio::select! {
                r = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
                    if let Ok((up, down)) = r {
                        broker.activity(&token, up + down, Instant::now());
                    }
                }
                _ = watch => {}
            }
        }
        broker.close_connection(&token, Instant::now());
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "rusty-license")
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// ─── Administration : file d'attente ──────────────────────────────────────────

fn admin_only(st: &AppState, headers: &HeaderMap) -> Result<(String, String), Response> {
    let Some((user, session)) = account(st, headers) else { return Err(Redirect::to("/").into_response()) };
    if !auth::is_admin_now(&st.config(), &Who::User { name: user.clone(), admin: false }) {
        log::warn!("Supervision des licences refusée à {user} (pas administrateur)");
        return Err(forbidden(st));
    }
    Ok((user, session))
}

async fn admin_page(State(st): St, headers: HeaderMap) -> Response {
    let (_, session) = match admin_only(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let token = csrf(&session);
    let cfg = st.config();
    let broker = st.licenses.clone();
    let now = Instant::now();
    let view = broker.view(now);
    let mut body = format!(
        "<meta http-equiv=\"refresh\" content=\"5\"><div class=\"top\"><div><h1>{}</h1><div class=\"muted\">{}</div></div><div><a href=\"/admin\">{}</a></div></div>",
        esc(&st.t("licenses.admin_title")),
        esc(&st.t("licenses.admin_intro")),
        esc(&st.t("web.back"))
    );
    if cfg.licenses.is_empty() {
        body.push_str(&format!("<div class=\"card\"><p class=\"muted\">{}</p></div>", esc(&st.t("licenses.none"))));
    }
    for lic in &cfg.licenses {
        body.push_str(&license_block(&st, lic, &view, &broker.stats(&lic.name), &token));
    }
    page(&st, &st.t("licenses.admin_title"), &body).into_response()
}

fn license_block(st: &AppState, lic: &License, view: &[licenses::MountView], s: &licenses::Stats, token: &str) -> String {
    let used = view.iter().filter(|m| m.license == lic.name && m.state == MountState::Active).count();
    let waiting = view.iter().filter(|m| m.license == lic.name && matches!(m.state, MountState::Queued { .. })).count();
    let mut rows = String::new();
    for m in view.iter().filter(|m| m.license == lic.name) {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td class=\"muted\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>\
             <form class=\"inline\" method=\"post\" action=\"/admin/licenses\"><input type=\"hidden\" name=\"csrf\" value=\"{token}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"alt\">{}</button></form></td></tr>",
            esc(&state_text(st, &m.state)),
            esc(&m.user),
            esc(&m.client),
            esc(&human_secs(m.waited_secs)),
            esc(&if m.state == MountState::Active { human_secs(m.active_secs) } else { "-".into() }),
            esc(&human_secs(m.idle_secs)),
            m.connections,
            m.id,
            esc(&st.t("licenses.kill"))
        ));
    }
    if rows.is_empty() {
        rows = format!("<tr><td class=\"muted\">{}</td></tr>", esc(&st.t("licenses.queue_empty")));
    }
    format!(
        "<h2>{name}</h2><div class=\"card\"><p>{seats}</p><p class=\"muted\">{stats}</p>\
         <table><tr><th>{h_state}</th><th>{h_user}</th><th>{h_client}</th><th>{h_wait}</th><th>{h_active}</th><th>{h_idle}</th><th>{h_conn}</th><th></th></tr>{rows}</table></div>",
        name = esc(&lic.name),
        seats = esc(&st.tf("licenses.usage", &[("used", &used.to_string()), ("seats", &lic.seats.to_string()), ("waiting", &waiting.to_string())])),
        stats = esc(&st.tf(
            "licenses.stats",
            &[
                ("served", &s.served.to_string()),
                ("wait", &human_secs(s.avg_wait_secs.round() as u64)),
                ("session", &human_secs(s.avg_session_secs.round() as u64)),
                ("connect", &format!("{:.0}", s.avg_connect_ms)),
            ]
        )),
        h_state = esc(&st.t("licenses.col_state")),
        h_user = esc(&st.t("web.user")),
        h_client = esc(&st.t("licenses.col_client")),
        h_wait = esc(&st.t("licenses.col_wait")),
        h_active = esc(&st.t("licenses.col_active")),
        h_idle = esc(&st.t("licenses.col_idle")),
        h_conn = esc(&st.t("licenses.col_connections")),
    )
}

async fn admin_post(State(st): St, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let (user, session) = match admin_only(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if form.get("csrf").map(String::as_str) != Some(csrf(&session).as_str()) {
        log::warn!("Supervision des licences : jeton CSRF invalide pour {user}");
        return forbidden(&st);
    }
    if let Some(id) = form.get("id").and_then(|i| i.parse::<u64>().ok()) {
        if st.licenses.end(id, EndReason::Killed, &st.config().licenses, Instant::now()) {
            log::info!("Supervision des licences par {user} : session {id} terminée");
        }
    }
    Redirect::to("/admin/licenses").into_response()
}
