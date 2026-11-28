//! Annonce du serveur sur le réseau local (mDNS / DNS-SD) : le nom `<machine>.local`
//! répond avec les adresses de l'ordinateur, et les services web et WebDAV sont
//! visibles des explorateurs de réseau. Résolu nativement par Windows 10+, macOS,
//! Linux (Avahi), Android et iOS. Désactivable (nom de machine vide).

use mdns_sd::{ServiceDaemon, ServiceInfo};
use std::net::IpAddr;

pub struct Announcer {
    daemon: ServiceDaemon,
}

impl Announcer {
    pub fn start(machine_name: &str, ips: &[IpAddr], port: u16, https: bool) -> Result<Self, String> {
        let daemon = ServiceDaemon::new().map_err(|e| e.to_string())?;
        let host = format!("{machine_name}.local.");
        let (web, dav) = if https { ("_https._tcp.local.", "_webdavs._tcp.local.") } else { ("_http._tcp.local.", "_webdav._tcp.local.") };
        for ty in [web, dav] {
            let props: &[(&str, &str)] = &[("path", if ty == dav { "/dav/" } else { "/" })];
            let info = ServiceInfo::new(ty, "Rusty Share", &host, ips, port, props).map_err(|e| e.to_string())?;
            daemon.register(info).map_err(|e| e.to_string())?;
        }
        Ok(Self { daemon })
    }

    pub fn stop(self) {
        let _ = self.daemon.shutdown();
    }
}
