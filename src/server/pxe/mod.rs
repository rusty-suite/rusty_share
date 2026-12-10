//! Démarrage réseau (PXE) : un service **séparé du partage de documents**, démarré et
//! arrêté à part, qui ne sert que les images de la bibliothèque ISO.
//!
//! - [`dhcp`] : ProxyDHCP (ports 67 et 4011), aucune adresse attribuée ;
//! - [`tftp`] : premier programme de démarrage (iPXE intégré), port 69 ;
//! - HTTP en clair (port réglable) : menu iPXE, scripts de démarrage, images et fichiers
//!   dans les images — **réseau local seulement**, lecture seule ;
//! - [`menu`] : menu et reconnaissance des distributions ; [`iso9660`] : lecture des ISO ;
//! - [`host`] : sous Linux, service système qui fait tourner le tout (ports réservés).
//!
//! En clair car un poste qui démarre ne connaît pas le certificat du serveur ; rien d'autre
//! que la bibliothèque n'est servi par ce chemin.

pub mod dhcp;
pub mod host;
pub mod iso9660;
pub mod menu;
pub mod ports;
pub mod tftp;

use crate::config::Config;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path as UrlPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Programmes iPXE officiels (voir `assets/ipxe/README.md`).
const UNDIONLY: &[u8] = include_bytes!("../../../assets/ipxe/undionly.kpxe");
const IPXE_EFI: &[u8] = include_bytes!("../../../assets/ipxe/ipxe.efi");
const SNPONLY: &[u8] = include_bytes!("../../../assets/ipxe/snponly.efi");

/// État des trois parties du service, à montrer dans l'application.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PxeStatus {
    pub address: Ipv4Addr,
    /// Adresse du menu iPXE.
    pub menu: String,
    pub dhcp: Result<(), String>,
    pub tftp: Result<(), String>,
}

pub struct Pxe {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub status: PxeStatus,
}

/// Données des pages HTTP du démarrage réseau.
struct Http {
    cfg: Arc<RwLock<Config>>,
    base: String,
}

/// Adresse IPv4 de la carte choisie (vide : carte principale) ; `Err` : clé de langue.
pub fn pick_address(cfg: &Config) -> Result<Ipv4Addr, &'static str> {
    if !cfg.iso.root.is_dir() {
        return Err("iso.no_root");
    }
    let ips = if cfg.iso.pxe.interface.is_empty() { crate::server::local_ips() } else { crate::server::card_ips(&cfg.iso.pxe.interface).unwrap_or_default() };
    ips.into_iter()
        .find_map(|ip| match ip {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .ok_or("pxe.no_address")
}

/// Nom système de la carte qui porte `address`.
#[cfg_attr(windows, allow(dead_code))]
fn interface_of(address: Ipv4Addr) -> Option<String> {
    netdev::get_interfaces().into_iter().find(|i| i.ipv4.iter().any(|n| n.addr() == address)).map(|i| i.name)
}

impl Pxe {
    /// Démarre le service sur `address` ; le HTTP doit démarrer (sinon erreur), le DHCP et
    /// le TFTP disent dans l'état s'ils ont pu écouter (port déjà pris, droits…).
    pub fn start(cfg: Arc<RwLock<Config>>, address: Ipv4Addr, http_port: u16) -> Result<Self, String> {
        let http_addr = SocketAddr::new(address.into(), http_port);
        let base = format!("http://{address}:{http_port}");
        let menu = format!("{base}/pxe/menu.ipxe");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(Result<(), String>, Result<(), String>), String>>();
        let state = Arc::new(Http { cfg, base: base.clone() });
        let menu_url = menu.clone();
        let thread = std::thread::Builder::new()
            .name("pxe".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => return drop(ready_tx.send(Err(e.to_string()))),
                };
                rt.block_on(async move {
                    let listener = match tokio::net::TcpListener::bind(http_addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let who = if e.kind() == std::io::ErrorKind::AddrInUse { crate::server::pxe::ports::owner_text(ports::Proto::Tcp, http_port) } else { None };
                            let text = match who {
                                Some(w) => format!("HTTP ({http_port}) : port déjà utilisé par {w} — changez le port HTTP du PXE"),
                                None => format!("{http_addr} : {e}"),
                            };
                            return drop(ready_tx.send(Err(text)));
                        }
                    };
                    let files: tftp::Files = Arc::new(HashMap::from([
                        ("undionly.kpxe".to_string(), UNDIONLY),
                        ("ipxe.efi".to_string(), IPXE_EFI),
                        ("snponly.efi".to_string(), SNPONLY),
                    ]));
                    let tftp_status = match tokio::net::UdpSocket::bind(SocketAddr::new(address.into(), 69)).await {
                        Ok(sock) => {
                            tokio::spawn(tftp::serve(sock, files));
                            Ok(())
                        }
                        Err(e) => Err(busy_text("TFTP", 69, &e)),
                    };
                    let dhcp_status = start_dhcp(address, menu_url).await;
                    let _ = ready_tx.send(Ok((dhcp_status, tftp_status)));
                    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
                    let serve = axum::serve(listener, app).with_graceful_shutdown(async {
                        let _ = stop_rx.await;
                    });
                    if let Err(e) = serve.await {
                        log::error!("PXE arrêté sur erreur : {e}");
                    }
                });
            })
            .map_err(|e| e.to_string())?;
        let (dhcp, tftp) = ready_rx.recv_timeout(std::time::Duration::from_secs(10)).map_err(|_| "le démarrage réseau ne répond pas".to_string())??;
        log::info!("Démarrage réseau (PXE) sur {address}, menu {menu}");
        Ok(Self { stop: Some(stop_tx), thread: Some(thread), status: PxeStatus { address, menu, dhcp, tftp } })
    }

    pub fn stop(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        // Les écoutes UDP s'arrêtent avec l'environnement du fil.
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        log::info!("Démarrage réseau (PXE) arrêté");
    }
}

/// Message d'un port impossible à ouvrir, avec le programme qui le tient s'il est connu.
fn busy_text(part: &str, port: u16, e: &std::io::Error) -> String {
    match (e.kind(), ports::owner(port)) {
        (std::io::ErrorKind::AddrInUse, Some(who)) => format!("{part} ({port}) : port déjà utilisé par {who}"),
        _ => format!("{part} ({port}) : {e}"),
    }
}

/// Port 67 (demandes diffusées par les postes qui démarrent), écoute **liée à la carte
/// choisie** pour que la réponse, diffusée elle aussi, reparte sur ce réseau-là et non sur
/// celui de la route par défaut :
/// - Windows : socket sur l'adresse de la carte (Windows y remet les demandes diffusées) ;
///   à défaut, toutes les cartes ;
/// - Linux : toutes les adresses mais rattaché à la carte (`SO_BINDTODEVICE`, droit
///   `CAP_NET_RAW` du service, voir [`host`]) ; `SO_REUSEADDR` pour cohabiter avec un
///   serveur DHCP limité à d'autres cartes (machines virtuelles).
#[cfg(windows)]
async fn bind_discover(address: Ipv4Addr) -> Result<tokio::net::UdpSocket, String> {
    match tokio::net::UdpSocket::bind((address, 67)).await {
        Ok(s) => Ok(s),
        Err(e) => {
            log::info!("PXE : port 67 indisponible sur {address} ({e}), écoute sur toutes les cartes");
            tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 67)).await.map_err(|e2| busy_text("DHCP", 67, &e2))
        }
    }
}

#[cfg(not(windows))]
async fn bind_discover(address: Ipv4Addr) -> Result<tokio::net::UdpSocket, String> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| busy_text("DHCP", 67, &e))?;
    let _ = sock.set_reuse_address(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(dev) = interface_of(address) {
        if let Err(e) = sock.bind_device(Some(dev.as_bytes())) {
            log::info!("PXE : écoute non rattachée à {dev} ({e}) : réponses par la route par défaut");
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = interface_of(address);
    sock.bind(&std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, 67)).into()).map_err(|e| busy_text("DHCP", 67, &e))?;
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    tokio::net::UdpSocket::from_std(sock.into()).map_err(|e| e.to_string())
}

/// ProxyDHCP sur les ports 67 (diffusion) et 4011.
async fn start_dhcp(address: Ipv4Addr, menu: String) -> Result<(), String> {
    let discover = bind_discover(address).await?;
    discover.set_broadcast(true).map_err(|e| e.to_string())?;
    let boot = tokio::net::UdpSocket::bind((address, 4011)).await.map_err(|e| busy_text("PXE", 4011, &e))?;
    let menu2 = menu.clone();
    tokio::spawn(dhcp_loop(discover, address, menu, true));
    tokio::spawn(dhcp_loop(boot, address, menu2, false));
    Ok(())
}

async fn dhcp_loop(sock: tokio::net::UdpSocket, address: Ipv4Addr, menu: String, broadcast: bool) {
    let mut buf = vec![0u8; 1500];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else { continue };
        let Some(req) = dhcp::parse(&buf[..n]) else { continue };
        let Some(file) = dhcp::boot_file(&req, &menu) else {
            log::info!("PXE : architecture {} non prise en charge", req.arch);
            continue;
        };
        let reply = dhcp::reply(&req, address, &file);
        // Découverte : réponse diffusée (le client n'a pas encore d'adresse), ou au relais DHCP.
        let to = if !broadcast {
            peer
        } else if req.giaddr != [0; 4] {
            SocketAddr::new(Ipv4Addr::from(req.giaddr).into(), 67)
        } else {
            SocketAddr::new(Ipv4Addr::BROADCAST.into(), 68)
        };
        if let Err(e) = sock.send_to(&reply, to).await {
            log::warn!("PXE : réponse impossible : {e}");
        } else {
            log::info!("PXE : {file} proposé à {}", mac(&req.chaddr));
        }
    }
}

fn mac(chaddr: &[u8; 16]) -> String {
    chaddr[..6].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn router(state: Arc<Http>) -> Router {
    Router::new()
        .route("/pxe/menu.ipxe", get(menu_page))
        .route("/pxe/boot/{name}", get(boot_page))
        .route("/pxe/iso/{id}", get(iso_page))
        .route("/pxe/f/{id}/{*path}", get(file_page))
        .with_state(state)
}

/// Images de la bibliothèque, ou refus si l'appelant n'est pas sur le réseau local.
fn images(st: &Http, addr: SocketAddr) -> Result<(PathBuf, Vec<crate::server::iso::IsoFile>), Response> {
    if !crate::server::web::is_local(addr.ip()) {
        log::warn!("PXE : demande refusée de {addr} (hors du réseau local)");
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    let root = st.cfg.read().map(|c| c.iso.root.clone()).unwrap_or_default();
    if !root.is_dir() {
        log::warn!("PXE : dossier des images introuvable");
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let files = crate::server::iso::scan(&root);
    Ok((root, files))
}

fn script(text: String) -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()
}

async fn menu_page(State(st): State<Arc<Http>>, ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    match images(&st, addr) {
        // Texte ASCII : la police d'iPXE n'a pas les accents.
        Ok((_, files)) => script(menu::menu_script(&st.base, &files, "Rusty Share", "Demarrer sur le disque local")),
        Err(r) => r,
    }
}

fn find<'a>(files: &'a [crate::server::iso::IsoFile], id: &str) -> Option<&'a crate::server::iso::IsoFile> {
    files.iter().find(|f| menu::image_id(&f.rel) == id)
}

async fn boot_page(State(st): State<Arc<Http>>, ConnectInfo(addr): ConnectInfo<SocketAddr>, UrlPath(name): UrlPath<String>) -> Response {
    let (_, files) = match images(&st, addr) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let id = name.trim_start_matches('i').trim_end_matches(".ipxe");
    let Some(f) = find(&files, id) else {
        log::warn!("PXE : image {id} introuvable (bibliothèque changée ?) pour {addr}");
        return StatusCode::NOT_FOUND.into_response();
    };
    let (file_base, iso_url) = (format!("{}/pxe/f/{id}/", st.base), format!("{}/pxe/iso/{id}", st.base));
    let path = f.path.clone();
    let boot = tokio::task::spawn_blocking(move || iso9660::Iso::open(&path).map(|mut iso| menu::detect(&mut iso, &file_base, &iso_url)).unwrap_or(menu::Boot::Sanboot)).await.unwrap_or(menu::Boot::Sanboot);
    log::info!("PXE : démarrage de {} ({:?}) pour {addr}", f.rel, match &boot { menu::Boot::Linux { name, .. } => *name, menu::Boot::Sanboot => "sanboot" });
    script(menu::boot_script(&boot, &format!("{}/pxe/f/{id}/", st.base), &format!("{}/pxe/iso/{id}", st.base)))
}

async fn iso_page(State(st): State<Arc<Http>>, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, UrlPath(id): UrlPath<String>) -> Response {
    let (_, files) = match images(&st, addr) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(f) = find(&files, &id) else {
        log::warn!("PXE : image {id} introuvable pour {addr}");
        return StatusCode::NOT_FOUND.into_response();
    };
    log::info!("PXE : envoi de l'ISO {} à {addr}{}", f.rel, range_text(&headers));
    serve_slice(&f.path, 0, f.size, &headers).await
}

async fn file_page(State(st): State<Arc<Http>>, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, UrlPath((id, path)): UrlPath<(String, String)>) -> Response {
    let (_, files) = match images(&st, addr) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(f) = find(&files, &id) else { return StatusCode::NOT_FOUND.into_response() };
    let iso_path = f.path.clone();
    let inner = path.clone();
    let extent = tokio::task::spawn_blocking(move || iso9660::Iso::open(&iso_path).ok().and_then(|mut iso| iso.find(&inner))).await.ok().flatten();
    match extent {
        Some(e) => {
            log::info!("PXE : envoi de {path} ({} octets) depuis {} à {addr}{}", e.len, f.rel, range_text(&headers));
            serve_slice(&f.path, e.offset, e.len, &headers).await
        }
        None => {
            log::warn!("PXE : {path} introuvable dans {} (demandé par {addr})", f.rel);
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

/// « (bytes=a-b) » pour une reprise, rien sinon (journal).
fn range_text(headers: &HeaderMap) -> String {
    headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(|r| format!(" ({r})")).unwrap_or_default()
}

/// Envoie la portion `[base, base + len)` d'un fichier, avec reprise (`Range`).
async fn serve_slice(path: &Path, base: u64, len: u64, headers: &HeaderMap) -> Response {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let Ok(mut file) = tokio::fs::File::open(path).await else { return StatusCode::NOT_FOUND.into_response() };
    let range = crate::server::preview::parse_range(headers.get(header::RANGE).and_then(|v| v.to_str().ok()), len);
    let (status, start, count) = match range {
        crate::server::preview::RangeReq::Full => (StatusCode::OK, 0, len),
        crate::server::preview::RangeReq::Partial(s, e) => (StatusCode::PARTIAL_CONTENT, s, e - s + 1),
        crate::server::preview::RangeReq::Unsatisfiable => return StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
    };
    if file.seek(std::io::SeekFrom::Start(base + start)).await.is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut res = Response::new(Body::from_stream(tokio_util::io::ReaderStream::new(file.take(count))));
    *res.status_mut() = status;
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status == StatusCode::PARTIAL_CONTENT {
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{len}", start + count - 1)) {
            h.insert(header::CONTENT_RANGE, v);
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Service réel sur ce poste (HTTP seulement : le DHCP et le TFTP demandent des ports
    /// réservés) : menu, script Ubuntu, fichier dans l'ISO avec reprise, refus hors réseau.
    #[test]
    fn http_side_serves_menu_scripts_and_files_inside_isos() {
        let dir = std::env::temp_dir().join(format!("rs_pxe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Linux")).unwrap();
        std::fs::write(dir.join("Linux/ubuntu.iso"), iso9660::tests::sample_iso()).unwrap();
        let mut cfg = Config::default();
        cfg.iso.root = dir.clone();
        let cfg = Arc::new(RwLock::new(cfg));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let port = 18069 + (std::process::id() % 500) as u16;
        let state = Arc::new(Http { cfg, base: format!("http://127.0.0.1:{port}") });
        rt.spawn(async move {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            axum::serve(l, router(state).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let base = format!("http://127.0.0.1:{port}");
        let get = |p: &str| ureq::get(&format!("{base}{p}")).call().unwrap().into_string().unwrap();
        let id = menu::image_id("Linux/ubuntu.iso");
        let m = get("/pxe/menu.ipxe");
        assert!(m.contains(&format!("item i{id} ubuntu.iso (Linux)")), "{m}");
        let s = get(&format!("/pxe/boot/i{id}.ipxe"));
        assert!(s.contains(&format!("kernel {base}/pxe/f/{id}/casper/vmlinuz")) && s.contains("url=") && s.contains("boot\n"), "{s}");
        assert_eq!(get(&format!("/pxe/f/{id}/casper/vmlinuz")), "KERNEL");
        let r = ureq::get(&format!("{base}/pxe/f/{id}/casper/initrd")).set("Range", "bytes=2-").call().unwrap();
        assert_eq!((r.status(), r.into_string().unwrap()), (206, "ITRD!".to_string()));
        assert_eq!(ureq::get(&format!("{base}/pxe/f/{id}/../../secret")).call().map(|r| r.status()).unwrap_or_else(|e| match e { ureq::Error::Status(c, _) => c, _ => 0 }), 404);
        assert!(matches!(ureq::get(&format!("{base}/pxe/boot/izzz.ipxe")).call(), Err(ureq::Error::Status(404, _))));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
