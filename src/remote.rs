//! Accès depuis l'extérieur (désactivé par défaut) : redirection automatique du port sur le
//! routeur (UPnP IGD), retrait à l'arrêt, adresse publique, consignes de redirection manuelle.
//!
//! Principes :
//! - rien n'est demandé au routeur tant que l'utilisateur n'a pas activé l'option (après un
//!   avertissement de risque) ;
//! - le port est ouvert pour une durée limitée (bail) et renouvelé tant que le serveur tourne ;
//!   il est retiré à l'arrêt. Un routeur qui n'accepte que les baux permanents est géré, et le
//!   retrait à l'arrêt reste fait ;
//! - l'adresse publique est d'abord demandée au routeur ; un service neutre n'est interrogé
//!   qu'une seule fois par activation, et seulement si le réglage l'autorise ;
//! - si la redirection échoue, on affiche ce qu'il faut régler à la main (IP locale, port,
//!   protocole) au lieu d'échouer en silence.
//!
//! La logique (décisions, messages) est séparée du réseau (`Router`) pour être testée sans
//! réseau réel.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Durée du bail demandé au routeur (renouvelé à mi-parcours) : si le programme se ferme
/// brutalement, la redirection disparaît d'elle-même.
pub const LEASE_SECS: u32 = 3600;
const RENEW_EVERY: Duration = Duration::from_secs(1800);
/// Nom affiché dans la liste des redirections du routeur.
const DESCRIPTION: &str = "Rusty Share";
/// Service neutre qui renvoie seulement l'adresse IP de l'appelant, en texte.
pub const PUBLIC_IP_SERVICE: &str = "https://api.ipify.org";
/// Attente maximale du retrait de la redirection à l'arrêt (le routeur peut être lent).
const STOP_WAIT: Duration = Duration::from_secs(5);

/// Nature d'une adresse IPv4 vue du routeur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpKind {
    Public,
    /// Adresse privée : un autre routeur est probablement devant celui-ci.
    Private,
    /// Adresse partagée par l'opérateur (CGNAT, 100.64.0.0/10) : aucune redirection ne marchera.
    Cgnat,
}

pub fn classify(ip: Ipv4Addr) -> IpKind {
    let o = ip.octets();
    if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
        IpKind::Private
    } else if o[0] == 100 && (64..128).contains(&o[1]) {
        IpKind::Cgnat
    } else {
        IpKind::Public
    }
}

/// D'où vient l'adresse publique affichée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicIp {
    Router(IpAddr),
    Service(IpAddr),
    /// Inconnue ; `lookup_off` = le service externe n'a pas été interrogé car le réglage est coupé.
    Unknown { lookup_off: bool },
}

impl PublicIp {
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            PublicIp::Router(ip) | PublicIp::Service(ip) => Some(*ip),
            PublicIp::Unknown { .. } => None,
        }
    }

    /// Nature de l'adresse (seulement pour l'IPv4).
    pub fn kind(&self) -> Option<IpKind> {
        match self.ip()? {
            IpAddr::V4(v4) => Some(classify(v4)),
            IpAddr::V6(_) => Some(IpKind::Public),
        }
    }
}

/// Adresse publique : routeur d'abord ; sinon, UNE seule requête au service neutre, et
/// seulement si `lookup_enabled`. `lookup` n'est appelée qu'en dernier recours.
pub fn resolve_public_ip(router: Option<IpAddr>, lookup_enabled: bool, lookup: impl FnOnce() -> Option<IpAddr>) -> PublicIp {
    if let Some(ip) = router {
        return PublicIp::Router(ip);
    }
    if !lookup_enabled {
        return PublicIp::Unknown { lookup_off: true };
    }
    match lookup() {
        Some(ip) => PublicIp::Service(ip),
        None => PublicIp::Unknown { lookup_off: false },
    }
}

/// Ce qu'il faut régler à la main dans le routeur.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manual {
    pub local_ip: Ipv4Addr,
    pub port: u16,
    pub protocol: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Aucun routeur UPnP n'a répondu (UPnP souvent désactivé sur la box).
    NoGateway,
    /// Ce port est déjà redirigé vers un autre appareil.
    PortInUse,
    /// Le routeur a refusé (texte du routeur).
    Refused(String),
}

impl Failure {
    /// Clé de langue du message.
    pub fn key(&self) -> &'static str {
        match self {
            Failure::NoGateway => "remote.fail_no_gateway",
            Failure::PortInUse => "remote.fail_in_use",
            Failure::Refused(_) => "remote.fail_refused",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Working,
    Mapped { port: u16, public: PublicIp },
    Failed { failure: Failure, manual: Manual, public: PublicIp },
}

/// Erreur d'ajout de redirection, réduite à ce qui change la décision.
#[derive(Debug, PartialEq, Eq)]
pub enum AddError {
    /// Le routeur n'accepte que les baux permanents (durée 0).
    PermanentOnly,
    InUse,
    Other(String),
}

/// Le routeur vu par la logique (implémenté pour UPnP, et par un faux dans les tests).
pub trait Router {
    fn external_ip(&self) -> Option<IpAddr>;
    fn add_tcp(&self, port: u16, local: SocketAddr, lease: u32) -> Result<(), AddError>;
    fn remove_tcp(&self, port: u16) -> Result<(), String>;
}

/// Demande la redirection au routeur et détermine l'état à afficher.
pub fn establish(router: &dyn Router, local: SocketAddr, lookup_enabled: bool, lookup: impl FnOnce() -> Option<IpAddr>) -> Status {
    let port = local.port();
    let result = match router.add_tcp(port, local, LEASE_SECS) {
        // Certains routeurs refusent tout bail limité : on retombe sur un bail permanent
        // (la redirection est de toute façon retirée à l'arrêt).
        Err(AddError::PermanentOnly) => router.add_tcp(port, local, 0),
        r => r,
    };
    let public = resolve_public_ip(router.external_ip(), lookup_enabled, lookup);
    match result {
        Ok(()) => Status::Mapped { port, public },
        Err(e) => Status::Failed {
            failure: match e {
                AddError::InUse => Failure::PortInUse,
                AddError::PermanentOnly => Failure::Refused("permanent lease".into()),
                AddError::Other(s) => Failure::Refused(s),
            },
            manual: manual_for(local),
            public,
        },
    }
}

/// État quand aucun routeur UPnP ne répond.
pub fn no_gateway(local: SocketAddr, lookup_enabled: bool, lookup: impl FnOnce() -> Option<IpAddr>) -> Status {
    Status::Failed { failure: Failure::NoGateway, manual: manual_for(local), public: resolve_public_ip(None, lookup_enabled, lookup) }
}

fn manual_for(local: SocketAddr) -> Manual {
    let ip = match local.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    Manual { local_ip: ip, port: local.port(), protocol: "TCP" }
}

/// UPnP IGD réel (crate `igd-next`).
struct Upnp(igd_next::Gateway);

impl Router for Upnp {
    fn external_ip(&self) -> Option<IpAddr> {
        self.0.get_external_ip().ok()
    }
    fn add_tcp(&self, port: u16, local: SocketAddr, lease: u32) -> Result<(), AddError> {
        use igd_next::AddPortError as E;
        self.0.add_port(igd_next::PortMappingProtocol::TCP, port, local, lease, DESCRIPTION).map_err(|e| match e {
            E::OnlyPermanentLeasesSupported => AddError::PermanentOnly,
            E::PortInUse => AddError::InUse,
            other => AddError::Other(other.to_string()),
        })
    }
    fn remove_tcp(&self, port: u16) -> Result<(), String> {
        self.0.remove_port(igd_next::PortMappingProtocol::TCP, port).map_err(|e| e.to_string())
    }
}

/// Interroge UNE fois le service neutre d'adresse publique (HTTPS, court délai).
pub fn lookup_public_ip(user_agent: &str) -> Option<IpAddr> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).user_agent(user_agent).build();
    agent.get(PUBLIC_IP_SERVICE).call().ok()?.into_string().ok()?.trim().parse().ok()
}

/// Attend `dur` par tranches d'une seconde ; `true` si l'arrêt a été demandé entre-temps.
fn sleep_or_stop(stop: &AtomicBool, dur: Duration) -> bool {
    let mut waited = Duration::ZERO;
    while waited < dur {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
        waited += Duration::from_secs(1);
    }
    stop.load(Ordering::Relaxed)
}

/// Redirection en cours (fil de fond) : état lisible par l'interface, retrait à l'arrêt.
pub struct Mapping {
    status: Arc<Mutex<Status>>,
    stop: Arc<AtomicBool>,
    done: Receiver<()>,
}

impl Mapping {
    /// Lance la demande au routeur pour `local` (adresse et port du serveur sur le réseau local).
    pub fn start(local: SocketAddr, lookup_enabled: bool, user_agent: String) -> Self {
        let status = Arc::new(Mutex::new(Status::Working));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, done) = mpsc::channel();
        let (st, sp) = (status.clone(), stop.clone());
        std::thread::spawn(move || {
            let set = |s: Status| {
                if let Ok(mut g) = st.lock() {
                    *g = s;
                }
            };
            let lookup = || lookup_public_ip(&user_agent);
            // La recherche part de la carte du serveur : sur un PC à plusieurs cartes, c'est
            // le bon réseau qui est interrogé.
            let mut options = igd_next::SearchOptions::default();
            options.bind_addr = SocketAddr::new(local.ip(), 0);
            options.timeout = Some(Duration::from_secs(5));
            options.single_search_timeout = Some(Duration::from_secs(3));
            match igd_next::search_gateway(options) {
                Err(e) => {
                    log::info!("Accès extérieur : aucun routeur UPnP ({e})");
                    set(no_gateway(local, lookup_enabled, lookup));
                    while !sleep_or_stop(&sp, Duration::from_secs(5)) {}
                }
                Ok(gw) => {
                    let router = Upnp(gw);
                    let status = establish(&router, local, lookup_enabled, lookup);
                    let mapped = matches!(status, Status::Mapped { .. });
                    match &status {
                        Status::Mapped { port, .. } => log::info!("Accès extérieur : port {port} redirigé sur le routeur"),
                        Status::Failed { failure, .. } => log::info!("Accès extérieur : redirection impossible ({})", failure.key()),
                        Status::Working => {}
                    }
                    set(status);
                    if mapped {
                        // Renouvellement du bail tant que le serveur tourne.
                        while !sleep_or_stop(&sp, RENEW_EVERY) {
                            if router.add_tcp(local.port(), local, LEASE_SECS).is_err() && router.add_tcp(local.port(), local, 0).is_err() {
                                log::warn!("Accès extérieur : renouvellement de la redirection impossible");
                            }
                        }
                        match router.remove_tcp(local.port()) {
                            Ok(()) => log::info!("Accès extérieur : redirection retirée"),
                            Err(e) => log::warn!("Accès extérieur : retrait de la redirection impossible ({e})"),
                        }
                    } else {
                        while !sleep_or_stop(&sp, Duration::from_secs(5)) {}
                    }
                }
            }
            let _ = tx.send(());
        });
        Self { status, stop, done }
    }

    pub fn status(&self) -> Status {
        self.status.lock().map(|s| s.clone()).unwrap_or(Status::Working)
    }

    /// Arrête et retire la redirection (attend un court instant que le routeur réponde).
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.done.recv_timeout(STOP_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Faux routeur : enregistre les demandes, réponses programmées.
    struct Fake {
        external: Option<IpAddr>,
        add: RefCell<Vec<Result<(), AddError>>>,
        leases: RefCell<Vec<u32>>,
    }

    impl Fake {
        fn new(external: Option<&str>, add: Vec<Result<(), AddError>>) -> Self {
            Self { external: external.map(|s| s.parse().unwrap()), add: RefCell::new(add), leases: RefCell::new(vec![]) }
        }
    }

    impl Router for Fake {
        fn external_ip(&self) -> Option<IpAddr> {
            self.external
        }
        fn add_tcp(&self, _port: u16, _local: SocketAddr, lease: u32) -> Result<(), AddError> {
            self.leases.borrow_mut().push(lease);
            self.add.borrow_mut().remove(0)
        }
        fn remove_tcp(&self, _port: u16) -> Result<(), String> {
            Ok(())
        }
    }

    fn local() -> SocketAddr {
        "192.168.1.20:8443".parse().unwrap()
    }

    #[test]
    fn address_kinds_are_classified() {
        assert_eq!(classify("203.0.113.9".parse().unwrap()), IpKind::Public);
        assert_eq!(classify("8.8.8.8".parse().unwrap()), IpKind::Public);
        for private in ["10.0.0.1", "192.168.1.1", "172.16.5.5", "169.254.1.1", "127.0.0.1", "0.0.0.0"] {
            assert_eq!(classify(private.parse().unwrap()), IpKind::Private, "{private}");
        }
        for cgnat in ["100.64.0.1", "100.100.3.4", "100.127.255.254"] {
            assert_eq!(classify(cgnat.parse().unwrap()), IpKind::Cgnat, "{cgnat}");
        }
        assert_eq!(classify("100.128.0.1".parse().unwrap()), IpKind::Public);
        assert_eq!(classify("100.63.0.1".parse().unwrap()), IpKind::Public);
    }

    #[test]
    fn public_ip_prefers_the_router_and_calls_the_service_at_most_once() {
        let calls = RefCell::new(0);
        let lookup = || {
            *calls.borrow_mut() += 1;
            Some("198.51.100.7".parse().unwrap())
        };
        // Le routeur répond : jamais de requête externe.
        let r = resolve_public_ip(Some("203.0.113.9".parse().unwrap()), true, lookup);
        assert_eq!(r, PublicIp::Router("203.0.113.9".parse().unwrap()));
        assert_eq!(*calls.borrow(), 0);
        // Réglage coupé : jamais de requête externe, et on le dit.
        assert_eq!(resolve_public_ip(None, false, lookup), PublicIp::Unknown { lookup_off: true });
        assert_eq!(*calls.borrow(), 0);
        // Sinon, une seule requête.
        assert_eq!(resolve_public_ip(None, true, lookup), PublicIp::Service("198.51.100.7".parse().unwrap()));
        assert_eq!(*calls.borrow(), 1);
        // Service muet : adresse inconnue (réglage actif).
        assert_eq!(resolve_public_ip(None, true, || None), PublicIp::Unknown { lookup_off: false });
    }

    #[test]
    fn successful_mapping_reports_port_and_public_ip() {
        let router = Fake::new(Some("203.0.113.9"), vec![Ok(())]);
        let s = establish(&router, local(), false, || panic!("pas de requête externe"));
        assert_eq!(s, Status::Mapped { port: 8443, public: PublicIp::Router("203.0.113.9".parse().unwrap()) });
        assert_eq!(*router.leases.borrow(), vec![LEASE_SECS], "bail limité demandé d'abord");
    }

    #[test]
    fn permanent_only_routers_get_a_second_try_with_lease_zero() {
        let router = Fake::new(None, vec![Err(AddError::PermanentOnly), Ok(())]);
        let s = establish(&router, local(), false, || None);
        assert!(matches!(s, Status::Mapped { port: 8443, public: PublicIp::Unknown { lookup_off: true } }));
        assert_eq!(*router.leases.borrow(), vec![LEASE_SECS, 0]);
    }

    #[test]
    fn failure_gives_the_manual_redirection_to_do() {
        let router = Fake::new(Some("203.0.113.9"), vec![Err(AddError::InUse)]);
        let s = establish(&router, local(), false, || None);
        let Status::Failed { failure, manual, .. } = s else { panic!("échec attendu") };
        assert_eq!(failure, Failure::PortInUse);
        assert_eq!(failure.key(), "remote.fail_in_use");
        assert_eq!(manual, Manual { local_ip: "192.168.1.20".parse().unwrap(), port: 8443, protocol: "TCP" });
        let router = Fake::new(None, vec![Err(AddError::Other("refusé".into()))]);
        let Status::Failed { failure, .. } = establish(&router, local(), false, || None) else { panic!() };
        assert_eq!(failure, Failure::Refused("refusé".into()));
        assert_eq!(failure.key(), "remote.fail_refused");
        // Aucun routeur UPnP : mêmes consignes, adresse publique via le service si autorisé.
        let s = no_gateway(local(), true, || Some("198.51.100.7".parse().unwrap()));
        let Status::Failed { failure, manual, public } = s else { panic!() };
        assert_eq!((failure, manual.port, manual.protocol), (Failure::NoGateway, 8443, "TCP"));
        assert_eq!(public, PublicIp::Service("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn shared_or_private_router_addresses_are_flagged() {
        assert_eq!(PublicIp::Router("100.70.1.1".parse().unwrap()).kind(), Some(IpKind::Cgnat));
        assert_eq!(PublicIp::Service("192.168.0.1".parse().unwrap()).kind(), Some(IpKind::Private));
        assert_eq!(PublicIp::Router("203.0.113.9".parse().unwrap()).kind(), Some(IpKind::Public));
        assert_eq!(PublicIp::Unknown { lookup_off: true }.kind(), None);
        assert_eq!(PublicIp::Router("203.0.113.9".parse().unwrap()).ip(), Some("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn sleep_returns_at_once_when_stopped() {
        let stop = AtomicBool::new(true);
        let t = std::time::Instant::now();
        assert!(sleep_or_stop(&stop, Duration::from_secs(30)));
        assert!(t.elapsed() < Duration::from_secs(2));
    }
}
