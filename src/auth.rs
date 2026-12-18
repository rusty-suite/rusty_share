//! Authentification : mots de passe (Argon2id), clés d'accès (jetons aléatoires),
//! sessions web et limitation des essais.

use crate::config::{AccessKey, Account, Config, Right};
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Longueur minimale d'un mot de passe de compte.
pub const MIN_PASSWORD: usize = 10;
/// Essais de connexion ratés tolérés par adresse avant blocage temporaire.
pub const MAX_FAILURES: u32 = 8;
pub const LOCKOUT: Duration = Duration::from_secs(300);
/// Durée de vie d'une session web inactive.
pub const SESSION_IDLE: Duration = Duration::from_secs(8 * 3600);

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// Jeton aléatoire de 32 octets, encodé en base64 URL (43 caractères).
pub fn random_token() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("générateur aléatoire du système");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn key_hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// Adresse de connexion par lien : `<adresse du serveur>key/<clé>` (l'adresse se termine par `/`).
/// La clé en clair n'est jamais journalisée.
pub fn connection_link(base_url: &str, key: &str) -> String {
    format!("{}/key/{key}", base_url.trim_end_matches('/'))
}

/// Génère une nouvelle clé pour `label` et révoque l'ancienne (l'empreinte est remplacée).
/// Renvoie la clé en clair ; `None` si l'étiquette n'existe pas.
pub fn regenerate_key(cfg: &mut Config, label: &str) -> Option<String> {
    let k = cfg.keys.iter_mut().find(|k| k.label == label)?;
    let fresh = AccessKey::generate(label);
    k.key_hash = fresh.key_hash;
    k.key = fresh.key.clone();
    Some(fresh.key)
}

/// Comparaison en temps constant (évite de révéler le préfixe correct par la durée).
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Identité authentifiée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    User { name: String, admin: bool },
    Key { label: String },
}

impl Who {
    pub fn display(&self) -> &str {
        match self {
            Who::User { name, .. } => name,
            Who::Key { label } => label,
        }
    }
}

/// Droits d'une identité (relus dans la configuration à chaque requête : un droit
/// retiré s'applique immédiatement).
pub fn rights_of<'a>(cfg: &'a Config, who: &Who) -> Option<&'a BTreeMap<String, Right>> {
    match who {
        Who::User { name, .. } => cfg.accounts.iter().find(|a| &a.user == name).map(|a| &a.rights),
        Who::Key { label } => cfg.keys.iter().find(|k| &k.label == label).map(|k| &k.rights),
    }
}

/// Rôle administrateur RELU dans la configuration : une rétrogradation ou une suppression
/// de compte s'applique tout de suite, sans attendre la fin de la session ouverte.
pub fn is_admin_now(cfg: &Config, who: &Who) -> bool {
    match who {
        Who::User { name, .. } => cfg.accounts.iter().any(|a| &a.user == name && a.admin),
        Who::Key { .. } => false,
    }
}

pub fn login_password(cfg: &Config, user: &str, password: &str) -> Option<Who> {
    let acc: &Account = cfg.accounts.iter().find(|a| a.user == user)?;
    verify_password(password, &acc.password_hash).then(|| Who::User { name: acc.user.clone(), admin: acc.admin })
}

pub fn login_key(cfg: &Config, key: &str) -> Option<Who> {
    let h = key_hash(key.trim());
    let k: &AccessKey = cfg.keys.iter().find(|k| same(&k.key_hash, &h))?;
    Some(Who::Key { label: k.label.clone() })
}

/// Sessions web (jeton de cookie → identité) et compteur d'échecs par adresse.
#[derive(Default)]
pub struct Sessions {
    sessions: Mutex<HashMap<String, (Who, Instant)>>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Sessions {
    pub fn create(&self, who: Who) -> String {
        let token = random_token();
        if let Ok(mut s) = self.sessions.lock() {
            s.retain(|_, (_, seen)| seen.elapsed() < SESSION_IDLE);
            s.insert(token.clone(), (who, Instant::now()));
        }
        token
    }

    pub fn get(&self, token: &str) -> Option<Who> {
        let mut s = self.sessions.lock().ok()?;
        let entry = s.get_mut(token)?;
        if entry.1.elapsed() > SESSION_IDLE {
            s.remove(token);
            return None;
        }
        entry.1 = Instant::now();
        Some(entry.0.clone())
    }

    pub fn remove(&self, token: &str) {
        if let Ok(mut s) = self.sessions.lock() {
            s.remove(token);
        }
    }

    /// `true` si l'adresse est bloquée après trop d'échecs.
    pub fn locked(&self, ip: IpAddr) -> bool {
        self.failures
            .lock()
            .ok()
            .and_then(|f| f.get(&ip).copied())
            .is_some_and(|(n, since)| n >= MAX_FAILURES && since.elapsed() < LOCKOUT)
    }

    pub fn failed(&self, ip: IpAddr) {
        if let Ok(mut f) = self.failures.lock() {
            let e = f.entry(ip).or_insert((0, Instant::now()));
            if e.1.elapsed() >= LOCKOUT {
                *e = (0, Instant::now());
            }
            e.0 += 1;
            e.1 = Instant::now();
        }
    }

    pub fn succeeded(&self, ip: IpAddr) {
        if let Ok(mut f) = self.failures.lock() {
            f.remove(&ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_hashed_and_verified() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "pas une empreinte"));
    }

    #[test]
    fn regenerated_key_revokes_the_old_one() {
        let old = random_token();
        let mut cfg = Config { keys: vec![AccessKey { label: "tablette".into(), key_hash: key_hash(&old), key: old.clone(), rights: Default::default() }], ..Default::default() };
        let new = regenerate_key(&mut cfg, "tablette").unwrap();
        assert_ne!(old, new);
        assert_eq!(login_key(&cfg, &old), None);
        assert_eq!(login_key(&cfg, &new), Some(Who::Key { label: "tablette".into() }));
        assert!(regenerate_key(&mut cfg, "inconnue").is_none());
        assert_eq!(connection_link("https://a.local:8443/", &new), format!("https://a.local:8443/key/{new}"));
    }

    #[test]
    fn keys_are_random_and_checked_by_hash() {
        let k = random_token();
        assert_eq!(k.len(), 43);
        assert_ne!(k, random_token());
        let cfg = Config { keys: vec![AccessKey { label: "tablette".into(), key_hash: key_hash(&k), key: k.clone(), rights: Default::default() }], ..Default::default() };
        assert_eq!(login_key(&cfg, &k), Some(Who::Key { label: "tablette".into() }));
        assert_eq!(login_key(&cfg, "mauvaise"), None);
    }

    #[test]
    fn accounts_log_in_with_their_password_only() {
        let cfg = Config {
            accounts: vec![Account { user: "anna".into(), password_hash: hash_password("motdepasse12").unwrap(), admin: true, rights: Default::default() }],
            ..Default::default()
        };
        assert_eq!(login_password(&cfg, "anna", "motdepasse12"), Some(Who::User { name: "anna".into(), admin: true }));
        assert_eq!(login_password(&cfg, "anna", "autre"), None);
        assert_eq!(login_password(&cfg, "bob", "motdepasse12"), None);
    }

    #[test]
    fn admin_role_is_read_from_the_configuration() {
        let mut cfg = Config {
            accounts: vec![Account { user: "anna".into(), password_hash: "x".into(), admin: true, rights: Default::default() }],
            ..Default::default()
        };
        // La session a été ouverte quand anna était administratrice.
        let session = Who::User { name: "anna".into(), admin: true };
        assert!(is_admin_now(&cfg, &session));
        cfg.accounts[0].admin = false;
        assert!(!is_admin_now(&cfg, &session), "rétrogradée : plus administratrice");
        cfg.accounts.clear();
        assert!(!is_admin_now(&cfg, &session), "compte supprimé");
        assert!(!is_admin_now(&cfg, &Who::Key { label: "anna".into() }), "une clé n'est jamais administrateur");
    }

    #[test]
    fn repeated_failures_lock_the_address() {
        let s = Sessions::default();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!s.locked(ip));
            s.failed(ip);
        }
        assert!(s.locked(ip));
        s.succeeded(ip);
        assert!(!s.locked(ip));
    }

    #[test]
    fn sessions_round_trip() {
        let s = Sessions::default();
        let t = s.create(Who::Key { label: "k".into() });
        assert_eq!(s.get(&t), Some(Who::Key { label: "k".into() }));
        s.remove(&t);
        assert_eq!(s.get(&t), None);
    }
}
