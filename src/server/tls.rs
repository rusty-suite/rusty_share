//! Certificat HTTPS auto-signé, créé au premier démarrage et conservé dans
//! `<données>/tls/` (cert.pem, key.pem). Il couvre `<nom>.local`, `localhost` et les
//! adresses IP de l'ordinateur ; il est recréé si le nom de machine change.
//!
//! Un certificat auto-signé chiffre la connexion mais n'est reconnu par aucune autorité :
//! le navigateur affiche un avertissement la première fois. L'empreinte SHA-256 montrée
//! dans l'application permet de vérifier que c'est bien le bon serveur.

use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub struct Material {
    pub cert_pem: String,
    pub key_pem: String,
    /// Empreinte SHA-256 du certificat (DER), en paires hexadécimales séparées par `:`.
    pub fingerprint: String,
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("tls")
}

/// Noms couverts par le certificat.
pub fn names(machine_name: &str) -> Vec<String> {
    let mut n = vec!["localhost".to_string()];
    if !machine_name.is_empty() {
        n.push(format!("{machine_name}.local"));
        n.push(machine_name.to_string());
    }
    n
}

/// Charge le certificat existant s'il couvre encore les mêmes noms, sinon en crée un.
pub fn load_or_create(data_dir: &Path, machine_name: &str, ips: &[IpAddr]) -> Result<Material, String> {
    let d = dir(data_dir);
    let (cert_path, key_path, names_path) = (d.join("cert.pem"), d.join("key.pem"), d.join("names.txt"));
    // Noms et adresses couverts : un changement de l'un ou de l'autre recrée le certificat.
    let ip_list: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
    let wanted = format!("{};{}", names(machine_name).join(","), ip_list.join(","));
    if let (Ok(cert_pem), Ok(key_pem), Ok(stored)) =
        (std::fs::read_to_string(&cert_path), std::fs::read_to_string(&key_path), std::fs::read_to_string(&names_path))
    {
        if stored.trim() == wanted {
            let fingerprint = fingerprint_of(&cert_pem)?;
            return Ok(Material { cert_pem, key_pem, fingerprint });
        }
    }
    let mut params = rcgen::CertificateParams::new(names(machine_name)).map_err(|e| e.to_string())?;
    params.subject_alt_names.extend(ips.iter().map(|ip| rcgen::SanType::IpAddress(*ip)));
    params.distinguished_name.push(rcgen::DnType::CommonName, "Rusty Share");
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let (cert_pem, key_pem) = (cert.pem(), key.serialize_pem());
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    std::fs::write(&cert_path, &cert_pem).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, &key_pem).map_err(|e| e.to_string())?;
    std::fs::write(&names_path, &wanted).map_err(|e| e.to_string())?;
    log::info!("Certificat HTTPS créé pour {wanted}");
    let fingerprint = fingerprint_of(&cert_pem)?;
    Ok(Material { cert_pem, key_pem, fingerprint })
}

fn fingerprint_of(cert_pem: &str) -> Result<String, String> {
    let der = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .next()
        .ok_or("certificat vide")?
        .map_err(|e| e.to_string())?;
    Ok(Sha256::digest(der.as_ref()).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_is_created_once_then_reused() {
        let dir = std::env::temp_dir().join(format!("rusty_share_tls_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ips: Vec<IpAddr> = vec!["192.168.1.20".parse().unwrap()];
        let a = load_or_create(&dir, "bureau", &ips).unwrap();
        assert!(a.cert_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(a.fingerprint.len(), 32 * 3 - 1);
        let b = load_or_create(&dir, "bureau", &ips).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        // Nouveau nom de machine : nouveau certificat.
        let c = load_or_create(&dir, "salon", &ips).unwrap();
        assert_ne!(a.fingerprint, c.fingerprint);
        // Nouvelle adresse : nouveau certificat aussi.
        let d = load_or_create(&dir, "salon", &["10.0.0.5".parse().unwrap()]).unwrap();
        assert_ne!(c.fingerprint, d.fingerprint);
        let _ = std::fs::remove_dir_all(dir);
    }
}
