//! Démarrage réseau sous Linux : **service système dédié**, piloté par la fenêtre.
//!
//! Les ports 67 (DHCP) et 69 (TFTP) sont réservés (< 1024) : un programme lancé par
//! l'utilisateur ne peut pas les ouvrir. Donner ce droit à l'exécutable entier (capacité de
//! fichier) ferait traiter la fenêtre comme un programme privilégié : bus de session, portail
//! de fichiers et variables d'environnement seraient ignorés. À la place, une unité systemd
//! [`UNIT`] lance `rusty_share --pxe-service <dossier>` **sous le compte de la personne**,
//! avec seulement deux droits : `CAP_NET_BIND_SERVICE` (ports réservés) et `CAP_NET_RAW`
//! (écoute liée à la carte choisie, pour répondre sur le bon réseau).
//!
//! - Installation unique (une demande `pkexec`) : unité, démarrage avec l'ordinateur, ports
//!   ouverts dans le pare-feu (ufw ou firewalld, s'il est actif) ;
//! - ensuite, la fenêtre pilote le service par deux fichiers du dossier de données, sans
//!   nouvelle demande de droits : [`RUN_FILE`] (présent = PXE voulu) et [`STATUS_FILE`]
//!   (état, réécrit toutes les [`TICK`]) ;
//! - le service continue après la fermeture de la fenêtre, comme le partage en service.

use super::{Pxe, PxeStatus};
use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Argument du mode service PXE (suivi du dossier de données).
pub const SERVE_ARG: &str = "--pxe-service";
/// Nom de l'unité systemd.
pub const UNIT: &str = "rusty-suite-rusty-share-pxe.service";
/// Présent = le PXE doit tourner.
pub const RUN_FILE: &str = "pxe-run";
/// État écrit par le service.
pub const STATUS_FILE: &str = "pxe-status.json";
/// Ce qui a été installé (exécutable, port ouvert dans le pare-feu).
const SETUP_FILE: &str = "pxe-host.json";
/// Intervalle de lecture des réglages et d'écriture de l'état.
pub const TICK: Duration = Duration::from_secs(2);
/// État plus ancien : le service ne tourne pas.
const STALE_SECS: u64 = 8;

/// État publié par le service.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostStatus {
    /// Heure d'écriture (secondes Unix).
    pub at: u64,
    /// PXE en marche et état de ses parties.
    pub running: Option<PxeStatus>,
    /// Démarrage impossible : clé de langue (`iso.no_root`, `pxe.no_address`)…
    pub error_key: Option<String>,
    /// … ou texte de l'erreur.
    pub error: Option<String>,
}

/// Installation enregistrée : à refaire si l'exécutable ou le port HTTP change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Setup {
    exe: String,
    http_port: u16,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `--pxe-service <dossier>` → dossier de données.
pub fn serve_args(args: &[String]) -> Option<PathBuf> {
    match args {
        [flag, dir, ..] if flag == SERVE_ARG => Some(PathBuf::from(dir)),
        _ => None,
    }
}

/// Texte d'une valeur pour systemd : entre guillemets, `\` et `"` échappés.
fn unit_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Texte d'une valeur pour `sh` : entre apostrophes.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Unité systemd : sous le compte `user`, deux droits réseau seulement, relancée si elle
/// s'arrête (aussi après une mise à jour du programme, voir [`run`]).
pub fn unit_file(exe: &Path, data: &Path, user: &str) -> String {
    format!(
        "[Unit]\nDescription=Rusty Share PXE (Rusty Suite)\nAfter=network-online.target\nWants=network-online.target\n\n\
         [Service]\nType=simple\nUser={user}\nExecStart={} {SERVE_ARG} {}\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n\
         Restart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
        unit_quote(&exe.display().to_string()),
        unit_quote(&data.display().to_string())
    )
}

/// Ports du PXE pour le pare-feu : (port, protocole).
fn ports(http_port: u16) -> [(u16, &'static str); 4] {
    [(67, "udp"), (69, "udp"), (4011, "udp"), (http_port, "tcp")]
}

/// Commandes `sh` qui ouvrent (`open`) ou referment les ports, avec le pare-feu actif :
/// ufw (Ubuntu, Debian) ou firewalld (Fedora, openSUSE). Sans pare-feu actif : rien.
pub fn firewall_script(http_port: u16, open: bool) -> String {
    let ufw: Vec<String> = ports(http_port).iter().map(|(p, t)| format!("ufw {}allow {p}/{t} >/dev/null", if open { "" } else { "delete " })).collect();
    let fwd: Vec<String> = ports(http_port).iter().map(|(p, t)| format!("firewall-cmd -q --permanent --{}-port={p}/{t}", if open { "add" } else { "remove" })).collect();
    format!(
        "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then {}; fi; \
         if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd -q --state 2>/dev/null; then {}; firewall-cmd -q --reload; fi",
        ufw.join("; "),
        fwd.join("; ")
    )
}

/// Script (exécuté par `pkexec`) : unité copiée depuis `tmp_unit`, service activé et
/// redémarré, ports ouverts ; `old_port` : port HTTP ouvert lors d'une installation
/// précédente, refermé s'il a changé.
pub fn setup_script(tmp_unit: &Path, http_port: u16, old_port: Option<u16>) -> String {
    let close_old = match old_port {
        Some(p) if p != http_port => format!("{}; ", close_http_script(p)),
        _ => String::new(),
    };
    format!(
        "set -e; install -m 644 {} /etc/systemd/system/{UNIT}; systemctl daemon-reload; systemctl enable {UNIT}; systemctl restart {UNIT}; set +e; {close_old}{}; exit 0",
        sh_quote(&tmp_unit.display().to_string()),
        firewall_script(http_port, true)
    )
}

/// Referme seulement l'ancien port HTTP (les ports UDP restent utiles).
fn close_http_script(port: u16) -> String {
    format!(
        "if command -v ufw >/dev/null 2>&1; then ufw delete allow {port}/tcp >/dev/null; fi; \
         if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd -q --state 2>/dev/null; then firewall-cmd -q --permanent --remove-port={port}/tcp; firewall-cmd -q --reload; fi"
    )
}

/// Script de retrait : service arrêté et supprimé, ports refermés.
pub fn remove_script(http_port: u16) -> String {
    format!(
        "systemctl disable --now {UNIT} 2>/dev/null; rm -f /etc/systemd/system/{UNIT}; systemctl daemon-reload; {}; exit 0",
        firewall_script(http_port, false)
    )
}

fn read_setup(data: &Path) -> Option<Setup> {
    serde_json::from_slice(&std::fs::read(data.join(SETUP_FILE)).ok()?).ok()
}

fn current_exe() -> Option<String> {
    std::env::current_exe().ok().map(|p| p.display().to_string())
}

/// Le service est installé pour cet exécutable et ce port HTTP.
pub fn ready(data: &Path, http_port: u16) -> bool {
    Path::new("/etc/systemd/system").join(UNIT).is_file() && read_setup(data) == current_exe().map(|exe| Setup { exe, http_port })
}

/// Le service est installé (quel que soit le réglage).
pub fn installed() -> bool {
    Path::new("/etc/systemd/system").join(UNIT).is_file()
}

/// Lance `script` avec les droits d'administration (fenêtre `pkexec`).
fn pkexec(script: &str) -> Result<(), String> {
    match std::process::Command::new("pkexec").args(["sh", "-c", script]).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("pkexec : code {}", s.code().unwrap_or(-1))),
        Err(e) => Err(format!("pkexec : {e}")),
    }
}

/// Installe (ou met à jour) et démarre le service ; bloquant (attend la fenêtre `pkexec`).
pub fn install(data: &Path, http_port: u16) -> Result<(), String> {
    let exe = current_exe().ok_or("exécutable introuvable")?;
    let user = std::env::var("USER").map_err(|_| "compte inconnu".to_string())?;
    let tmp = data.join("pxe.unit");
    std::fs::write(&tmp, unit_file(Path::new(&exe), data, &user)).map_err(|e| e.to_string())?;
    let old = read_setup(data).map(|s| s.http_port);
    let r = pkexec(&setup_script(&tmp, http_port, old));
    let _ = std::fs::remove_file(&tmp);
    r?;
    let setup = serde_json::to_vec(&Setup { exe, http_port }).map_err(|e| e.to_string())?;
    std::fs::write(data.join(SETUP_FILE), setup).map_err(|e| e.to_string())?;
    log::info!("PXE : service système installé");
    Ok(())
}

/// Retire le service et referme les ports ; bloquant.
pub fn uninstall(data: &Path, http_port: u16) -> Result<(), String> {
    let port = read_setup(data).map(|s| s.http_port).unwrap_or(http_port);
    pkexec(&remove_script(port))?;
    let _ = std::fs::remove_file(data.join(SETUP_FILE));
    let _ = std::fs::remove_file(data.join(RUN_FILE));
    let _ = std::fs::remove_file(data.join(STATUS_FILE));
    log::info!("PXE : service système retiré");
    Ok(())
}

/// Demande au service de démarrer (`true`) ou d'arrêter le PXE.
pub fn want(data: &Path, on: bool) -> std::io::Result<()> {
    let path = data.join(RUN_FILE);
    if on {
        std::fs::write(path, b"1")
    } else {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// Le PXE est-il demandé ?
pub fn wanted(data: &Path) -> bool {
    data.join(RUN_FILE).is_file()
}

/// État récent du service (`None` : il ne tourne pas).
pub fn status(data: &Path) -> Option<HostStatus> {
    let s: HostStatus = serde_json::from_slice(&std::fs::read(data.join(STATUS_FILE)).ok()?).ok()?;
    fresh(&s, now()).then_some(s)
}

fn fresh(s: &HostStatus, at: u64) -> bool {
    at.saturating_sub(s.at) <= STALE_SECS
}

/// Réglages qui demandent de redémarrer le PXE quand ils changent.
fn restart_key(cfg: &Config) -> (PathBuf, u16, String) {
    (cfg.iso.root.clone(), cfg.iso.pxe.http_port, cfg.iso.pxe.interface.clone())
}

/// Boucle du service : suit [`RUN_FILE`] et les réglages, publie l'état. Ne revient pas.
pub fn run(data: PathBuf) -> Result<(), String> {
    let first = Config::load_checked(&data).0;
    // Démarrage automatique : le PXE reprend avec l'ordinateur.
    if first.iso.pxe.auto_start {
        let _ = want(&data, true);
    }
    let shared = Arc::new(RwLock::new(first));
    let mut pxe: Option<(Pxe, (PathBuf, u16, String))> = None;
    let mut last_error = None;
    log::info!("PXE : service système en marche");
    loop {
        // Programme remplacé par une mise à jour (paquet .deb) : on s'arrête, systemd relance
        // la nouvelle version.
        if current_exe().is_some_and(|e| e.ends_with(" (deleted)")) {
            log::info!("PXE : programme mis à jour, redémarrage du service");
            if let Some((p, _)) = pxe.take() {
                p.stop();
            }
            std::process::exit(0);
        }
        let cfg = Config::load_checked(&data).0;
        let key = restart_key(&cfg);
        if let Ok(mut c) = shared.write() {
            *c = cfg.clone();
        }
        let on = wanted(&data);
        if pxe.as_ref().is_some_and(|(_, k)| !on || *k != key) {
            if let Some((p, _)) = pxe.take() {
                p.stop();
            }
        }
        let mut status = HostStatus { at: now(), running: None, error_key: None, error: None };
        if on && pxe.is_none() {
            match super::pick_address(&cfg) {
                Err(k) => status.error_key = Some(k.to_string()),
                Ok(address) => match Pxe::start(shared.clone(), address, cfg.iso.pxe.http_port) {
                    Ok(p) => pxe = Some((p, key)),
                    Err(e) => status.error = Some(e),
                },
            }
        }
        status.running = pxe.as_ref().map(|(p, _)| p.status.clone());
        // Une même erreur n'est journalisée qu'une fois (nouvel essai à chaque tour).
        let err = status.error_key.clone().or(status.error.clone());
        if err.is_some() && err != last_error {
            log::warn!("PXE : démarrage impossible : {}", err.as_deref().unwrap_or_default());
        }
        last_error = err;
        if let Ok(bytes) = serde_json::to_vec(&status) {
            let _ = crate::safe_io::write_atomic(&data.join(STATUS_FILE), &bytes);
        }
        std::thread::sleep(TICK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_arguments_and_unit_are_built() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(serve_args(&args(&["--pxe-service", "/d"])), Some(PathBuf::from("/d")));
        assert_eq!(serve_args(&args(&["--serve"])), None);
        let u = unit_file(Path::new("/usr/bin/rusty_share"), Path::new("/home/a b/.local/share/x"), "alice");
        assert!(u.contains("User=alice"));
        assert!(u.contains("ExecStart=\"/usr/bin/rusty_share\" --pxe-service \"/home/a b/.local/share/x\""), "{u}");
        assert!(u.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW") && u.contains("Restart=always"));
    }

    #[test]
    fn firewall_opens_the_four_ports_and_paths_stay_quoted() {
        let s = firewall_script(8069, true);
        for p in ["ufw allow 67/udp", "ufw allow 69/udp", "ufw allow 4011/udp", "ufw allow 8069/tcp", "--add-port=4011/udp"] {
            assert!(s.contains(p), "{p} : {s}");
        }
        assert!(firewall_script(8069, false).contains("ufw delete allow 69/udp"));
        let setup = setup_script(Path::new("/tmp/o'k/pxe.unit"), 8070, Some(8069));
        assert!(setup.contains("install -m 644 '/tmp/o'\\''k/pxe.unit'"), "{setup}");
        assert!(setup.contains("ufw delete allow 8069/tcp") && setup.contains("ufw allow 8070/tcp"));
        assert!(!setup_script(Path::new("/t"), 8069, Some(8069)).contains("delete"), "même port : rien à refermer");
        assert!(remove_script(8069).contains(&format!("rm -f /etc/systemd/system/{UNIT}")));
    }

    /// Les scripts passés à `pkexec` sont du `sh` valide (vérifié par `sh -n`, sans exécuter).
    #[cfg(unix)]
    #[test]
    fn root_scripts_are_valid_shell() {
        for script in [setup_script(Path::new("/tmp/a b/pxe.unit"), 8070, Some(8069)), remove_script(8069)] {
            let st = std::process::Command::new("sh").args(["-n", "-c", &script]).status().unwrap();
            assert!(st.success(), "{script}");
        }
    }

    #[test]
    fn window_and_service_talk_through_files() {
        let dir = std::env::temp_dir().join(format!("rs_pxe_host_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!wanted(&dir));
        want(&dir, true).unwrap();
        assert!(wanted(&dir));
        want(&dir, false).unwrap();
        want(&dir, false).unwrap();
        assert!(!wanted(&dir));
        let s = HostStatus { at: now(), running: None, error_key: Some("pxe.no_address".into()), error: None };
        std::fs::write(dir.join(STATUS_FILE), serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(status(&dir), Some(s.clone()));
        assert!(!fresh(&s, s.at + STALE_SECS + 1), "état ancien : service arrêté");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
