//! Configuration du partage : dossiers partagés, comptes, clés d'accès, droits, serveur.
//!
//! Enregistrée dans `<données>/share.toml`. Les mots de passe ne sont jamais stockés :
//! seulement leur empreinte Argon2id (format PHC). Les clés d'accès sont stockées sous
//! forme d'empreinte SHA-256 : la clé elle-même n'est montrée qu'une fois, à sa création.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Droit d'un compte ou d'une clé sur un partage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Right {
    #[default]
    None,
    Read,
    ReadWrite,
}

impl Right {
    pub fn can_read(self) -> bool {
        self >= Right::Read
    }
    pub fn can_write(self) -> bool {
        self == Right::ReadWrite
    }
    pub fn key(self) -> &'static str {
        match self {
            Right::None => "right.none",
            Right::Read => "right.read",
            Right::ReadWrite => "right.read_write",
        }
    }
    pub const ALL: [Right; 3] = [Right::None, Right::Read, Right::ReadWrite];
}

/// Dossier (ou lecteur entier) partagé.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Nom visible dans l'adresse (`/files/<nom>`, `/dav/<nom>`).
    pub name: String,
    pub path: PathBuf,
    /// Lecture seule pour tout le monde, quels que soient les droits.
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub user: String,
    /// Empreinte Argon2id (format PHC).
    pub password_hash: String,
    /// Peut gérer partages, comptes et clés depuis la page d'administration web.
    #[serde(default)]
    pub admin: bool,
    /// Droits par partage (nom du partage → droit).
    #[serde(default)]
    pub rights: BTreeMap<String, Right>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessKey {
    pub label: String,
    /// Empreinte SHA-256 (hexadécimal) de la clé.
    pub key_hash: String,
    #[serde(default)]
    pub rights: BTreeMap<String, Right>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSettings {
    pub port: u16,
    /// HTTPS avec certificat auto-signé (désactivable pour un réseau de confiance).
    pub https: bool,
    /// Nom annoncé sur le réseau local (`<nom>.local`, mDNS) ; vide = pas d'annonce.
    pub machine_name: String,
    /// Écouter sur toutes les interfaces (réseau local) ou seulement cet ordinateur.
    pub lan: bool,
    /// Carte réseau dédiée (nom système de l'interface) : le serveur n'écoute, ne
    /// s'annonce et n'est certifié que sur ses adresses. Vide = interface principale.
    #[serde(default)]
    pub interface: String,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self { port: 8443, https: true, machine_name: default_machine_name(), lan: true, interface: String::new() }
    }
}

/// Nom de machine proposé : nom de l'ordinateur, réduit aux caractères permis par le DNS.
pub fn default_machine_name() -> String {
    let raw = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
    let name = dns_label(&raw);
    if name.is_empty() { "rusty-share".into() } else { name }
}

/// Étiquette DNS valide : lettres, chiffres et tirets, 63 caractères au plus.
pub fn dns_label(s: &str) -> String {
    let mut out: String = s
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out.trim_matches('-').chars().take(63).collect::<String>().trim_end_matches('-').to_string()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub shares: Vec<Share>,
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub keys: Vec<AccessKey>,
    #[serde(default)]
    pub server: ServerSettings,
}

impl Config {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("share.toml")
    }

    pub fn load(data_dir: &Path) -> Self {
        std::fs::read_to_string(Self::path(data_dir))
            .ok()
            .and_then(|t| toml::from_str(&t).map_err(|e| log::warn!("share.toml illisible : {e}")).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        // Écriture atomique : un fichier à moitié écrit ne doit jamais remplacer le bon.
        let tmp = Self::path(data_dir).with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(tmp, Self::path(data_dir))
    }

    pub fn share(&self, name: &str) -> Option<&Share> {
        self.shares.iter().find(|s| s.name == name)
    }

    /// Droit effectif d'un ensemble de droits sur un partage (lecture seule imposée par
    /// le partage comprise).
    pub fn effective(&self, rights: &BTreeMap<String, Right>, share: &str) -> Right {
        let Some(s) = self.share(share) else { return Right::None };
        let r = rights.get(share).copied().unwrap_or_default();
        if s.read_only { r.min(Right::Read) } else { r }
    }
}

/// Nom de partage valide dans une adresse : lettres, chiffres, `-`, `_`, `.` (sans `..`).
pub fn valid_share_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_are_ordered() {
        assert!(Right::ReadWrite.can_read() && Right::ReadWrite.can_write());
        assert!(Right::Read.can_read() && !Right::Read.can_write());
        assert!(!Right::None.can_read());
    }

    #[test]
    fn read_only_share_caps_rights() {
        let cfg = Config {
            shares: vec![
                Share { name: "photos".into(), path: "C:/p".into(), read_only: true },
                Share { name: "docs".into(), path: "C:/d".into(), read_only: false },
            ],
            ..Default::default()
        };
        let rights: BTreeMap<String, Right> = [("photos".into(), Right::ReadWrite), ("docs".into(), Right::ReadWrite)].into();
        assert_eq!(cfg.effective(&rights, "photos"), Right::Read);
        assert_eq!(cfg.effective(&rights, "docs"), Right::ReadWrite);
        assert_eq!(cfg.effective(&rights, "inconnu"), Right::None);
        assert_eq!(cfg.effective(&BTreeMap::new(), "docs"), Right::None);
    }

    #[test]
    fn dns_labels_and_share_names() {
        assert_eq!(dns_label("PC-Bureau_2"), "pc-bureau-2");
        assert_eq!(dns_label("  Éte!! "), "te");
        assert!(valid_share_name("Cle-USB_1.bak"));
        assert!(!valid_share_name("Clé"));
        assert!(!valid_share_name(".."));
        assert!(!valid_share_name("a/b"));
    }

    #[test]
    fn config_round_trips() {
        let dir = std::env::temp_dir().join(format!("rusty_share_cfg_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        cfg.shares.push(Share { name: "usb".into(), path: "E:\\".into(), read_only: false });
        cfg.save(&dir).unwrap();
        assert_eq!(Config::load(&dir), cfg);
        let _ = std::fs::remove_dir_all(dir);
    }
}
