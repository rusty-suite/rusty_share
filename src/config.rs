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
    /// Partage de fichiers choisis un par un (au lieu d'un dossier) : présentés comme
    /// un dossier virtuel, en lecture seule, sur la page web.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<PathBuf>,
    /// Créé depuis la page d'administration web (à partir d'un dossier déjà partagé) :
    /// seul ce type de partage peut aussi être retiré depuis le web.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub via_web: bool,
}

impl Share {
    pub fn folder(name: String, path: PathBuf) -> Self {
        Self { name, path, read_only: false, files: vec![], via_web: false }
    }

    pub fn collection(name: String, files: Vec<PathBuf>) -> Self {
        Self { name, path: PathBuf::new(), read_only: true, files, via_web: false }
    }

    pub fn is_collection(&self) -> bool {
        !self.files.is_empty()
    }

    /// Fichier d'un partage de fichiers, retrouvé par son nom exact.
    pub fn collection_file(&self, name: &str) -> Option<&PathBuf> {
        self.files.iter().find(|f| f.file_name().is_some_and(|n| n.to_string_lossy() == name))
    }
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
    /// Empreinte SHA-256 (hexadécimal) de la clé : seule valeur utilisée pour la connexion.
    pub key_hash: String,
    /// Clé en clair, conservée pour pouvoir revoir et recopier le lien de connexion. Le lien
    /// est fait pour être transmis ; le fichier de configuration reste dans le dossier de
    /// données de l'ordinateur serveur, et qui peut le lire peut déjà en changer les clés.
    /// Vide pour une clé créée avant la version 0.13 : « Nouveau lien » en refait une.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default)]
    pub rights: BTreeMap<String, Right>,
}

impl AccessKey {
    /// Nouvelle clé aléatoire pour `label`, sans droit.
    pub fn generate(label: &str) -> Self {
        let key = crate::auth::random_token();
        Self { label: label.to_string(), key_hash: crate::auth::key_hash(&key), key, rights: Default::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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

/// Accès depuis l'extérieur (Internet). Désactivé par défaut : il n'est activé qu'après un
/// avertissement de risque, et le réglage n'est enregistré qu'une fois celui-ci accepté.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteSettings {
    pub enabled: bool,
    /// Autoriser UNE requête à un service neutre pour connaître l'adresse publique quand le
    /// routeur ne la donne pas (désactivé par défaut : l'adresse de l'utilisateur sort alors du réseau local).
    pub public_ip_lookup: bool,
}

/// Limites de la vue web (envoi, archive zip, corbeille). Relues à chaque requête :
/// un changement dans l'application s'applique sans redémarrer le serveur.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebSettings {
    /// Taille maximale d'un fichier envoyé depuis le navigateur, en Mo (0 = sans limite).
    pub max_upload_mb: u32,
    /// Taille maximale d'une archive zip de dossier, en Mo (0 = sans limite).
    pub zip_max_mb: u32,
    /// Nombre maximal d'éléments dans une archive zip (0 = sans limite).
    pub zip_max_entries: u32,
    /// Jours de conservation des éléments supprimés (0 = jamais purgés).
    pub trash_days: u32,
}

impl Default for WebSettings {
    fn default() -> Self {
        Self { max_upload_mb: 2048, zip_max_mb: 4096, zip_max_entries: 10_000, trash_days: 30 }
    }
}

const MB: u64 = 1024 * 1024;

impl WebSettings {
    /// Limite d'envoi en octets (`None` = sans limite).
    pub fn max_upload_bytes(&self) -> Option<u64> {
        (self.max_upload_mb > 0).then(|| u64::from(self.max_upload_mb) * MB)
    }
    pub fn zip_max_bytes(&self) -> Option<u64> {
        (self.zip_max_mb > 0).then(|| u64::from(self.zip_max_mb) * MB)
    }
    pub fn zip_max_entries(&self) -> Option<usize> {
        (self.zip_max_entries > 0).then_some(self.zip_max_entries as usize)
    }
}

/// Bibliothèque ISO (et, plus tard, démarrage réseau PXE) : **séparée des partages de
/// documents**. Son dossier racine, ses adresses (`/iso`) et son accès lui sont propres ;
/// seules les images disque de ce dossier sont servies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IsoSettings {
    pub enabled: bool,
    /// Dossier racine des images (sous-dossiers compris).
    pub root: PathBuf,
    /// Accès sans compte depuis le réseau local (adresses privées seulement) : nécessaire à
    /// un poste qui démarre par le réseau, qui ne peut pas se connecter.
    pub open_lan: bool,
    /// Démarrage réseau (PXE) à partir de la bibliothèque.
    pub pxe: PxeSettings,
}

/// Démarrage réseau (PXE) : service séparé du partage, démarré à part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PxeSettings {
    /// Démarrer le service à l'ouverture du programme.
    pub auto_start: bool,
    /// Port HTTP (en clair, réseau local) du menu et des images.
    pub http_port: u16,
    /// Carte réseau du démarrage réseau (nom système) ; vide = carte principale.
    pub interface: String,
}

impl Default for PxeSettings {
    fn default() -> Self {
        Self { auto_start: false, http_port: 8069, interface: String::new() }
    }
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
    #[serde(default)]
    pub web: WebSettings,
    #[serde(default)]
    pub remote: RemoteSettings,
    /// Bibliothèque ISO (séparée des partages).
    #[serde(default)]
    pub iso: IsoSettings,
    /// Clés de licence partagées (relais vers le serveur de licences du fabricant).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub licenses: Vec<crate::licenses::License>,
}

impl Config {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("share.toml")
    }

    // Raccourci réservé aux tests : l'application passe par `load_checked` pour prévenir
    // l'utilisateur d'une sauvegarde. Hors tests, l'avertissement « jamais utilisé » fait
    // planter rustc 1.94 sous Linux (ICE dans le rendu du diagnostic).
    #[cfg(test)]
    pub fn load(data_dir: &Path) -> Self {
        Self::load_checked(data_dir).0
    }

    /// Charge `share.toml` section par section : une section illisible (ou un fichier
    /// entièrement illisible) n'empêche pas de lire les autres. Dans ce cas, une copie
    /// `share.toml.bak-<date>` est créée AVANT toute sauvegarde (qui sinon écraserait comptes,
    /// clés et partages par des valeurs vides) ; son chemin est renvoyé pour prévenir l'utilisateur.
    pub fn load_checked(data_dir: &Path) -> (Self, Option<PathBuf>) {
        let path = Self::path(data_dir);
        let Ok(text) = std::fs::read_to_string(&path) else { return (Self::default(), None) };
        let Ok(table) = text.parse::<toml::Table>() else {
            log::warn!("share.toml illisible");
            return (Self::default(), crate::safe_io::backup_unreadable(&path));
        };
        let mut bad = false;
        // Lit une section ; absente = défaut (ancien fichier), invalide = défaut + copie.
        fn section<T: serde::de::DeserializeOwned + Default>(t: &toml::Table, key: &str, bad: &mut bool) -> T {
            match t.get(key) {
                None => T::default(),
                Some(v) => v.clone().try_into().unwrap_or_else(|e| {
                    log::warn!("section [{key}] de share.toml illisible : {e}");
                    *bad = true;
                    T::default()
                }),
            }
        }
        let cfg = Self {
            shares: section(&table, "shares", &mut bad),
            accounts: section(&table, "accounts", &mut bad),
            keys: section(&table, "keys", &mut bad),
            server: section(&table, "server", &mut bad),
            web: section(&table, "web", &mut bad),
            remote: section(&table, "remote", &mut bad),
            licenses: section(&table, "licenses", &mut bad),
            iso: section(&table, "iso", &mut bad),
        };
        let backup = if bad { crate::safe_io::backup_unreadable(&path) } else { None };
        (cfg, backup)
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        // Écriture atomique : un fichier à moitié écrit ne doit jamais remplacer le bon.
        crate::safe_io::write_atomic(&Self::path(data_dir), text.as_bytes())
    }

    pub fn license(&self, name: &str) -> Option<&crate::licenses::License> {
        self.licenses.iter().find(|l| l.name == name)
    }

    pub fn share(&self, name: &str) -> Option<&Share> {
        self.shares.iter().find(|s| s.name == name)
    }

    /// Retire un partage ET les droits qui s'y rapportent : un partage recréé plus tard
    /// sous le même nom ne doit pas retrouver d'anciens droits.
    pub fn remove_share(&mut self, name: &str) {
        self.shares.retain(|s| s.name != name);
        self.accounts.iter_mut().for_each(|a| {
            a.rights.remove(name);
        });
        self.keys.iter_mut().for_each(|k| {
            k.rights.remove(name);
        });
    }

    /// Droit effectif d'un ensemble de droits sur un partage (lecture seule imposée par
    /// le partage comprise).
    pub fn effective(&self, rights: &BTreeMap<String, Right>, share: &str) -> Right {
        let Some(s) = self.share(share) else { return Right::None };
        let r = rights.get(share).copied().unwrap_or_default();
        // Un partage de fichiers est toujours en lecture seule.
        if s.read_only || s.is_collection() { r.min(Right::Read) } else { r }
    }

    /// Nom de partage libre à partir d'une proposition (`photos`, `photos-2`, …).
    pub fn unique_share_name(&self, base: &str) -> String {
        let base = if valid_share_name(base) { base.to_string() } else { "partage".to_string() };
        if self.share(&base).is_none() {
            return base;
        }
        (2..).map(|i| format!("{base}-{i}")).find(|n| self.share(n).is_none()).unwrap_or(base)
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
                Share { name: "photos".into(), path: "C:/p".into(), read_only: true, files: vec![], via_web: false },
                Share::folder("docs".into(), "C:/d".into()),
                Share::collection("lot".into(), vec!["C:/x/a.txt".into()]),
            ],
            ..Default::default()
        };
        let rights: BTreeMap<String, Right> = [("photos".into(), Right::ReadWrite), ("docs".into(), Right::ReadWrite)].into();
        assert_eq!(cfg.effective(&rights, "photos"), Right::Read);
        assert_eq!(cfg.effective(&rights, "docs"), Right::ReadWrite);
        assert_eq!(cfg.effective(&rights, "inconnu"), Right::None);
        assert_eq!(cfg.effective(&BTreeMap::new(), "docs"), Right::None);
        let lot: BTreeMap<String, Right> = [("lot".into(), Right::ReadWrite)].into();
        assert_eq!(cfg.effective(&lot, "lot"), Right::Read);
        assert_eq!(cfg.unique_share_name("docs"), "docs-2");
        assert_eq!(cfg.unique_share_name("neuf"), "neuf");
        assert_eq!(cfg.unique_share_name("Clé"), "partage");
        assert_eq!(cfg.share("lot").unwrap().collection_file("a.txt"), Some(&"C:/x/a.txt".into()));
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
        cfg.shares.push(Share::folder("usb".into(), "E:\\".into()));
        cfg.shares.push(Share::collection("lot".into(), vec!["E:\\a.txt".into()]));
        cfg.save(&dir).unwrap();
        assert_eq!(Config::load(&dir), cfg);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Fichier tel qu'écrit par v0.1.0 (sans `web`, `remote`, `files`, `via_web`) : il se charge
    /// sans perte et se ré-enregistre sans rien changer d'essentiel.
    #[test]
    fn share_toml_d_une_version_precedente_se_charge_sans_perte() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            Config::path(d.path()),
            "[[shares]]\nname = \"docs\"\npath = \"/srv/docs\"\nread_only = true\n\n\
             [[accounts]]\nuser = \"alice\"\npassword_hash = \"$argon2id$fixture\"\n[accounts.rights]\ndocs = \"ReadWrite\"\n\n\
             [server]\nport = 8123\n",
        )
        .unwrap();
        let (cfg, backup) = Config::load_checked(d.path());
        assert!(backup.is_none());
        assert_eq!(cfg.shares.len(), 1);
        assert_eq!(cfg.shares[0].name, "docs");
        assert!(cfg.shares[0].read_only && cfg.shares[0].files.is_empty() && !cfg.shares[0].via_web);
        assert_eq!(cfg.accounts[0].user, "alice");
        assert_eq!(cfg.accounts[0].password_hash, "$argon2id$fixture");
        assert_eq!(cfg.accounts[0].rights["docs"], Right::ReadWrite);
        assert_eq!(cfg.server.port, 8123);
        assert_eq!(cfg.web, WebSettings::default());
        cfg.save(d.path()).unwrap();
        assert_eq!(Config::load(d.path()), cfg);
    }

    #[test]
    fn un_fichier_illisible_est_copie_et_une_section_invalide_n_enleve_pas_les_autres() {
        let d = tempfile::tempdir().unwrap();
        let p = Config::path(d.path());
        std::fs::write(&p, "[[shares]\nname =").unwrap();
        let (cfg, backup) = Config::load_checked(d.path());
        assert_eq!(cfg, Config::default());
        assert_eq!(std::fs::read_to_string(backup.unwrap()).unwrap(), "[[shares]\nname =");

        let mixte = "[[shares]]\nname = \"a\"\npath = \"/a\"\n\n[server]\nport = \"pas un port\"\n";
        std::fs::write(&p, mixte).unwrap();
        let (cfg, backup) = Config::load_checked(d.path());
        assert_eq!(cfg.shares.len(), 1);
        assert!(backup.is_some());
    }
}
