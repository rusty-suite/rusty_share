//! Port déjà pris : quel programme ou quel **service Windows** le tient (affiché dans
//! l'onglet PXE avec un bouton pour l'arrêter : partage de connexion Internet, Hyper-V,
//! VMware, serveur DHCP/TFTP, autre serveur PXE…).
//!
//! Windows : `netstat -ano` (numéro du processus), `tasklist /SVC` (programme et services
//! qu'il héberge), `sc GetDisplayName` (nom lisible du service), sans fenêtre. Arrêter un
//! service ou fermer un programme passe par la demande de droits d'administration de
//! Windows (UAC). Ailleurs : non disponible (les noms demandent les droits administrateur).
// Hors Windows, la lecture de netstat/tasklist ne sert qu'aux tests.
#![cfg_attr(not(windows), allow(dead_code))]

/// Protocole d'un port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Udp => "UDP",
            Proto::Tcp => "TCP",
        }
    }
}

/// Service Windows hébergé par un processus : nom court (`SharedAccess`) et nom affiché
/// (« Partage de connexion Internet (ICS) »).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub display: String,
}

/// Processus qui tient un port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub pid: u32,
    pub exe: String,
    pub services: Vec<Service>,
}

impl Owner {
    /// « Partage de connexion Internet (SharedAccess) » ; sans service : « vmnat.exe (PID 12) ».
    pub fn label(&self) -> String {
        if self.services.is_empty() {
            format!("{} (PID {})", self.exe, self.pid)
        } else {
            self.services.iter().map(|s| if s.display.is_empty() || s.display == s.name { s.name.clone() } else { format!("{} ({})", s.display, s.name) }).collect::<Vec<_>>().join(", ")
        }
    }
}

/// Numéros des processus qui écoutent sur `port` : UDP (toute ligne), TCP (en écoute : adresse
/// distante `0.0.0.0:0` ou `[::]:0`, l'état est écrit dans la langue de Windows).
pub fn pids_on_proto(netstat: &str, proto: Proto, port: u16) -> Vec<u32> {
    let suffix = format!(":{port}");
    let mut pids: Vec<u32> = netstat
        .lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            // « UDP  0.0.0.0:67  *:*  1234 » ; « TCP  0.0.0.0:8080  0.0.0.0:0  LISTENING  1234 »
            let ok = cols.len() >= 4
                && cols[0].eq_ignore_ascii_case(proto.label())
                && cols[1].ends_with(&suffix)
                && (proto == Proto::Udp || cols[2].ends_with(":0"));
            ok.then(|| cols[cols.len() - 1].parse().ok()).flatten()
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Champs d'une ligne CSV de `tasklist` (« "a","b","c,d" »).
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in line.trim().chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Programme et services d'après `tasklist /SVC /FO CSV /NH` (« "svchost.exe","1234","A,B" ;
/// sans service : « N/A » ou un texte de la langue de Windows, avec espaces).
pub fn exe_and_services(csv: &str) -> Option<(String, Vec<String>)> {
    let f = csv_fields(csv.lines().next()?);
    let exe = f.first()?.trim().to_string();
    if exe.is_empty() || exe.starts_with("INFO") {
        return None;
    }
    let services = f.get(2).map(|s| s.split(',').map(str::trim).filter(|n| !n.is_empty() && *n != "N/A" && valid_service_name(n)).map(str::to_string).collect()).unwrap_or_default();
    Some((exe, services))
}

/// Nom affiché d'après `sc GetDisplayName` (« Name = Client DNS », quelle que soit la langue).
pub fn display_from_sc(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.split_once('=').map(|(_, v)| v.trim().to_string())).filter(|v| !v.is_empty())
}

/// Nom de service acceptable dans une commande (lettres, chiffres, `_ - . $`) : rien d'autre
/// ne passe à `sc`.
pub fn valid_service_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
}

/// Programme(s) qui tiennent le port UDP `port`, en texte (`None` si inconnu).
pub fn owner(port: u16) -> Option<String> {
    owner_text(Proto::Udp, port)
}

/// Programme(s) ou service(s) qui tiennent `port`, en texte (`None` si inconnu).
pub fn owner_text(proto: Proto, port: u16) -> Option<String> {
    let names: Vec<String> = owners(proto, port).iter().map(Owner::label).collect();
    (!names.is_empty()).then(|| names.join(", "))
}

#[cfg(windows)]
fn run(program: &str, args: &[&str]) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new(program).args(args).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Processus (autres que ce programme) qui tiennent `port`, avec leurs services.
#[cfg(windows)]
pub fn owners(proto: Proto, port: u16) -> Vec<Owner> {
    let Some(netstat) = run("netstat", &["-ano", "-p", proto.label()]) else { return Vec::new() };
    let me = std::process::id();
    pids_on_proto(&netstat, proto, port)
        .into_iter()
        .filter(|pid| *pid != me && *pid != 0)
        .filter_map(|pid| {
            let csv = run("tasklist", &["/SVC", "/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])?;
            let (exe, names) = exe_and_services(&csv)?;
            let services = names
                .into_iter()
                .map(|name| {
                    let display = run("sc", &["GetDisplayName", &name]).and_then(|o| display_from_sc(&o)).unwrap_or_default();
                    Service { name, display }
                })
                .collect();
            Some(Owner { pid, exe, services })
        })
        .collect()
}

#[cfg(not(windows))]
pub fn owners(_proto: Proto, _port: u16) -> Vec<Owner> {
    Vec::new()
}

/// Lance `program args` avec les droits d'administration (fenêtre UAC de Windows) et attend
/// la fin ; `Err` si refusé ou en échec.
#[cfg(windows)]
fn run_elevated(program: &str, args: &[&str]) -> Result<(), String> {
    // Arguments déjà validés (nom de service, numéro) : aucun guillemet possible.
    let list = args.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
    let script = format!("$p = Start-Process -FilePath '{program}' -ArgumentList {list} -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode");
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let st = std::process::Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script]).creation_flags(CREATE_NO_WINDOW).status().map_err(|e| e.to_string())?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("code {}", st.code().unwrap_or(-1)))
    }
}

/// Arrête le service Windows `name` (droits d'administration demandés).
#[cfg(windows)]
pub fn stop_service(name: &str) -> Result<(), String> {
    if !valid_service_name(name) {
        return Err("nom de service invalide".into());
    }
    run_elevated("sc.exe", &["stop", name])
}

/// Ferme le programme `pid` (droits d'administration demandés).
#[cfg(windows)]
pub fn end_process(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return Err("processus protégé".into());
    }
    run_elevated("taskkill.exe", &["/PID", &pid.to_string(), "/F"])
}

#[cfg(not(windows))]
pub fn stop_service(_name: &str) -> Result<(), String> {
    Err("non disponible".into())
}

#[cfg(not(windows))]
pub fn end_process(_pid: u32) -> Result<(), String> {
    Err("non disponible".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_and_tasklist_are_read() {
        let netstat = "\nConnexions actives\n\n  Proto  Adresse locale         Adresse distante       PID\n  UDP    0.0.0.0:67             *:*                                    4321\n  UDP    192.168.137.1:67       *:*                                    4321\n  UDP    0.0.0.0:6700           *:*                                    99\n  UDP    [::]:67                *:*                                    55\n";
        assert_eq!(pids_on_proto(netstat, Proto::Udp, 67), [55, 4321]);
        assert!(pids_on_proto(netstat, Proto::Udp, 69).is_empty());
        assert_eq!(exe_and_services("INFO: Aucune tâche en cours ne correspond aux critères spécifiés.\r\n"), None);
    }

    #[test]
    fn tcp_listeners_services_and_display_names_are_read() {
        let netstat = "  TCP    0.0.0.0:8080           0.0.0.0:0              LISTENING       77\n  TCP    10.0.0.2:8080          10.0.0.9:51000         ESTABLISHED     88\n  TCP    [::]:8080              [::]:0                 ÉCOUTE          77\n";
        assert_eq!(pids_on_proto(netstat, Proto::Tcp, 8080), [77]);
        assert_eq!(exe_and_services("\"svchost.exe\",\"1636\",\"RpcEptMapper,RpcSs\"\r\n"), Some(("svchost.exe".into(), vec!["RpcEptMapper".into(), "RpcSs".into()])));
        assert_eq!(exe_and_services("\"vmnat.exe\",\"12\",\"N/A\""), Some(("vmnat.exe".into(), vec![])));
        assert_eq!(exe_and_services("\"x.exe\",\"12\",\"Non disponible\""), Some(("x.exe".into(), vec![])));
        assert_eq!(display_from_sc("[SC] GetServiceDisplayName réussite(s)\r\nName = Client DNS\r\n"), Some("Client DNS".into()));
        assert!(valid_service_name("SharedAccess") && !valid_service_name("a b") && !valid_service_name("x';calc;'"));
        let o = Owner { pid: 9, exe: "svchost.exe".into(), services: vec![Service { name: "SharedAccess".into(), display: "Partage de connexion Internet (ICS)".into() }] };
        assert_eq!(o.label(), "Partage de connexion Internet (ICS) (SharedAccess)");
        assert_eq!(Owner { pid: 9, exe: "vmnat.exe".into(), services: vec![] }.label(), "vmnat.exe (PID 9)");
    }
}
