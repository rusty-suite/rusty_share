//! Port UDP déjà pris : quel programme le tient (affiché dans l'onglet PXE, pour savoir quoi
//! arrêter : partage de connexion Internet, Hyper-V, VMware, autre serveur PXE…).
//!
//! Windows : `netstat -ano -p UDP` (numéro du processus) puis `tasklist` (son nom), sans
//! fenêtre. Ailleurs : non disponible (les noms demandent les droits administrateur).

/// Numéros des processus qui écoutent sur le port UDP `port` (sortie de `netstat -ano`).
pub fn pids_on(netstat: &str, port: u16) -> Vec<u32> {
    let suffix = format!(":{port}");
    let mut pids: Vec<u32> = netstat
        .lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            // « UDP  0.0.0.0:67  *:*  1234 »
            (cols.len() >= 4 && cols[0].eq_ignore_ascii_case("UDP") && cols[1].ends_with(&suffix)).then(|| cols[cols.len() - 1].parse().ok()).flatten()
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Nom du programme d'après la sortie CSV de `tasklist /FO CSV /NH` (« "svchost.exe","1234",… »).
pub fn name_from_tasklist(csv: &str) -> Option<String> {
    let first = csv.lines().next()?.split(',').next()?.trim().trim_matches('"').to_string();
    (!first.is_empty() && !first.starts_with("INFO")).then_some(first)
}

/// Programme(s) qui tiennent le port UDP `port` (`None` si inconnu ou non disponible).
#[cfg(windows)]
pub fn owner(port: u16) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("netstat").args(["-ano", "-p", "UDP"]).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    let names: Vec<String> = pids_on(&String::from_utf8_lossy(&out.stdout), port)
        .into_iter()
        .filter_map(|pid| {
            let out = std::process::Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"]).creation_flags(CREATE_NO_WINDOW).output().ok()?;
            name_from_tasklist(&String::from_utf8_lossy(&out.stdout)).map(|n| format!("{n} (PID {pid})"))
        })
        .collect();
    (!names.is_empty()).then(|| names.join(", "))
}

#[cfg(not(windows))]
pub fn owner(_port: u16) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_and_tasklist_are_read() {
        let netstat = "\nConnexions actives\n\n  Proto  Adresse locale         Adresse distante       PID\n  UDP    0.0.0.0:67             *:*                                    4321\n  UDP    192.168.137.1:67       *:*                                    4321\n  UDP    0.0.0.0:6700           *:*                                    99\n  UDP    [::]:67                *:*                                    55\n";
        assert_eq!(pids_on(netstat, 67), [55, 4321]);
        assert!(pids_on(netstat, 69).is_empty());
        assert_eq!(name_from_tasklist("\"svchost.exe\",\"4321\",\"Services\",\"0\",\"12 345 Ko\"\r\n"), Some("svchost.exe".into()));
        assert_eq!(name_from_tasklist("INFO: Aucune tâche en cours ne correspond aux critères spécifiés.\r\n"), None);
    }
}
