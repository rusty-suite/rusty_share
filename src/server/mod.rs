//! Serveur de partage : démarrage, arrêt, adresses d'accès.
//!
//! Le serveur tourne dans son propre fil avec un environnement tokio ; l'interface le
//! démarre et l'arrête. La configuration est partagée : un droit modifié dans
//! l'application s'applique à la requête suivante, sans redémarrage.

mod account;
mod admin;
mod api;
mod control;
mod files;
pub mod iso;
mod journal;
pub mod licenses;
pub mod mdns;
mod preview;
pub mod pxe;
mod redirect;
pub mod tls;
mod trash;
pub mod web;
mod zipstream;

use crate::config::Config;
pub use control::{ControlRequest, Wake};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

/// Informations affichées quand le serveur tourne.
#[derive(Clone, Debug, PartialEq)]
pub struct Running {
    pub urls: Vec<String>,
    pub fingerprint: Option<String>,
    pub announced: bool,
    /// Adresse du serveur sur le réseau local (cible de la redirection de port du routeur).
    pub lan_ip: Option<Ipv4Addr>,
    pub port: u16,
}

pub struct Server {
    handle: axum_server::Handle,
    thread: Option<std::thread::JoinHandle<()>>,
    announcer: Option<mdns::Announcer>,
    control: Arc<control::Control>,
    pub info: Running,
    /// File d'attente des licences partagées (vue par l'onglet « Licences »).
    pub licenses: Arc<crate::licenses::Broker>,
}

/// Carte réseau proposée dans les réglages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetCard {
    /// Nom système (identifiant stable, enregistré dans la configuration).
    pub id: String,
    /// Nom lisible (ex. « Ethernet 2 ») et adresses.
    pub label: String,
    pub ips: Vec<IpAddr>,
}

/// Cartes réseau actives ayant au moins une adresse IPv4 (hors bouclage).
pub fn net_cards() -> Vec<NetCard> {
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.is_up() && !i.is_loopback())
        .filter_map(|i| {
            let ips: Vec<IpAddr> = i.ipv4.iter().map(|n| IpAddr::V4(n.addr())).filter(|ip| !ip.is_loopback()).collect();
            if ips.is_empty() {
                return None;
            }
            let name = i.friendly_name.clone().unwrap_or_else(|| i.name.clone());
            let list = ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ");
            Some(NetCard { id: i.name.clone(), label: format!("{name} ({list})"), ips })
        })
        .collect()
}

/// Carte principale (route vers Internet) : proposée par défaut comme carte dédiée.
pub fn main_card_id() -> Option<String> {
    netdev::get_default_interface().ok().map(|i| i.name)
}

/// Adresses de la carte dédiée, ou `None` si elle n'est plus présente.
pub fn card_ips(id: &str) -> Option<Vec<IpAddr>> {
    net_cards().into_iter().find(|c| c.id == id).map(|c| c.ips)
}

/// Adresses IPv4 de l'interface principale (celle qui porte la route vers Internet).
/// Les cartes virtuelles (VMware, WSL, VPN) sont écartées : annoncées sur le réseau,
/// elles feraient choisir aux autres appareils une adresse qu'ils ne peuvent pas joindre.
pub fn local_ips() -> Vec<IpAddr> {
    let main: Vec<IpAddr> = netdev::get_default_interface()
        .map(|i| i.ipv4.into_iter().map(|n| IpAddr::V4(n.addr())).collect())
        .unwrap_or_default();
    if !main.is_empty() {
        return main;
    }
    // Pas de route par défaut (réseau local sans Internet) : toutes les interfaces actives.
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.is_up() && !i.is_loopback())
        .flat_map(|i| i.ipv4.into_iter().map(|n| IpAddr::V4(n.addr())))
        .filter(|ip| !ip.is_loopback() && !matches!(ip, IpAddr::V4(v4) if v4.is_link_local()))
        .collect()
}

impl Server {
    #[cfg(test)]
    pub fn start(cfg: Arc<RwLock<Config>>, data_dir: PathBuf, texts: crate::lang::Lang) -> Result<Self, String> {
        Self::start_with(cfg, data_dir, texts, None)
    }

    /// Démarre le serveur ; `wake` est appelé quand la page d'administration web demande
    /// un arrêt ou un redémarrage (pour que l'application s'en occupe sans attendre).
    pub fn start_with(cfg: Arc<RwLock<Config>>, data_dir: PathBuf, texts: crate::lang::Lang, wake: Option<Wake>) -> Result<Self, String> {
        let settings = cfg.read().map_err(|e| e.to_string())?.server.clone();
        // Carte dédiée : seules ses adresses sont utilisées (écoute, annonce, certificat).
        let dedicated = if settings.lan && !settings.interface.is_empty() {
            Some(card_ips(&settings.interface).filter(|ips| !ips.is_empty()).ok_or_else(|| format!("{} : carte réseau absente", settings.interface))?)
        } else {
            None
        };
        let ips = match &dedicated {
            Some(ips) => ips.clone(),
            None if settings.lan => local_ips(),
            None => vec![],
        };
        let scheme = if settings.https { "https" } else { "http" };
        let bind = match &dedicated {
            Some(ips) => ips[0],
            None if settings.lan => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let addr = SocketAddr::new(bind, settings.port);
        // Vérifie tout de suite que le port est libre : l'erreur est affichée dans
        // l'application au lieu d'être perdue dans le fil du serveur.
        std::net::TcpListener::bind(addr).map_err(|e| format!("{addr} : {e}"))?;

        // Deux moteurs cryptographiques sont présents via les dépendances : rustls exige
        // d'en choisir un explicitement (sinon il s'arrête à la première connexion TLS).
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls = if settings.https { Some(tls::load_or_create(&data_dir, &settings.machine_name, &ips)?) } else { None };
        let fingerprint = tls.as_ref().map(|t| t.fingerprint.clone());
        let control = Arc::new(control::Control::new(wake));
        let maintenance_cfg = cfg.clone();
        let mut app_state = web::AppState::new(cfg, data_dir, settings.https, texts, control.clone());
        // Empreinte du certificat : incluse dans le lien de l'assistant client, qui vérifie
        // ainsi qu'il parle bien à ce serveur (certificat auto-signé).
        app_state.fingerprint = fingerprint.clone();
        let broker = app_state.licenses.clone();
        let maintenance_broker = broker.clone();
        let state = Arc::new(app_state);
        let app = web::router(state).into_make_service_with_connect_info::<SocketAddr>();
        let handle = axum_server::Handle::new();
        let h = handle.clone();
        // Le fil du serveur confirme qu'il écoute (ou renvoie l'erreur) : l'interface
        // n'affiche « En marche » que si le serveur répond vraiment.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let thread = std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => return log::error!("Serveur : environnement tokio impossible : {e}"),
            };
            rt.block_on(async move {
                licenses::spawn_maintenance(maintenance_cfg, maintenance_broker);
                let (watch, ready) = (h.clone(), ready_tx.clone());
                tokio::spawn(async move {
                    if watch.listening().await.is_some() {
                        let _ = ready.send(Ok(()));
                    }
                });
                let result = match tls {
                    Some(t) => match axum_server::tls_rustls::RustlsConfig::from_pem(t.cert_pem.into_bytes(), t.key_pem.into_bytes()).await {
                        // Le HTTP en clair reçu sur le port HTTPS est redirigé (voir `redirect`).
                        Ok(rc) => {
                            let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(rc).acceptor(redirect::HttpToHttps);
                            axum_server::bind(addr).acceptor(acceptor).handle(h).serve(app).await
                        }
                        Err(e) => Err(e),
                    },
                    None => axum_server::bind(addr).handle(h).serve(app).await,
                };
                if let Err(e) = result {
                    log::error!("Serveur arrêté sur erreur : {e}");
                    let _ = ready_tx.send(Err(e.to_string()));
                }
            });
        });

        match ready_rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                handle.shutdown();
                return Err("le serveur ne répond pas (voir le journal)".into());
            }
        }
        let mut urls = Vec::new();
        let port = if (settings.https && settings.port == 443) || (!settings.https && settings.port == 80) { String::new() } else { format!(":{}", settings.port) };
        if !settings.machine_name.is_empty() && settings.lan {
            urls.push(format!("{scheme}://{}.local{port}/", settings.machine_name));
        }
        urls.extend(ips.iter().map(|ip| format!("{scheme}://{ip}{port}/")));
        if !settings.lan {
            urls.push(format!("{scheme}://localhost{port}/"));
        }
        let announcer = if settings.lan && !settings.machine_name.is_empty() {
            match mdns::Announcer::start(&settings.machine_name, &ips, settings.port, settings.https) {
                Ok(a) => Some(a),
                Err(e) => {
                    log::warn!("Annonce mDNS impossible : {e}");
                    None
                }
            }
        } else {
            None
        };
        log::info!("Serveur démarré sur {addr} ({scheme})");
        let announced = announcer.is_some();
        // Première adresse IPv4 du réseau local : seulement si le serveur est joignable sur le réseau.
        let lan_ip = if settings.lan { ips.iter().find_map(|ip| if let IpAddr::V4(v4) = ip { Some(*v4) } else { None }) } else { None };
        Ok(Self { handle, thread: Some(thread), announcer, control, info: Running { urls, fingerprint, announced, lan_ip, port: settings.port }, licenses: broker })
    }

    /// Demande d'arrêt ou de redémarrage déposée par la page d'administration web.
    pub fn take_request(&self) -> Option<ControlRequest> {
        self.control.take()
    }

    pub fn stop(mut self) {
        if let Some(a) = self.announcer.take() {
            a.stop();
        }
        self.handle.graceful_shutdown(Some(std::time::Duration::from_secs(3)));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        log::info!("Serveur arrêté");
    }
}

#[cfg(test)]
mod tests;
