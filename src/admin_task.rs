//! Actions ponctuelles qui demandent les droits administrateur (Windows) : règles du
//! pare-feu, arrêt d'un service ou d'un programme qui tient un port du PXE.
//!
//! Plutôt que de lancer PowerShell, `netsh`, `sc` ou `taskkill` en administrateur (les
//! antivirus signalent ces lancements), le programme se relance lui-même en
//! administrateur (fenêtre UAC du kit, `rusty_core::elevate`) avec [`ARG`] et l'action ;
//! cette instance sans fenêtre fait l'action par l'API Windows puis se ferme avec son
//! code de sortie. Si le programme est déjà administrateur, l'action est faite sur place.
//!
//! L'instance élevée n'accepte que les actions de [`Task`], avec des arguments vérifiés :
//! jamais de commande ni de chemin venus de l'extérieur.
// Hors Windows, seule l'analyse des arguments sert (tests).
#![cfg_attr(not(windows), allow(dead_code))]

/// Argument de l'instance administrateur.
pub const ARG: &str = "--admin-task";

/// Action administrateur.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Task {
    /// Retire les règles du pare-feu de cet exécutable.
    FirewallRemove,
    /// Crée les règles du PXE pour ce port HTTP.
    FirewallPxe(u16),
    /// Arrête un service Windows (nom court vérifié).
    StopService(String),
    /// Ferme un programme (numéro de processus).
    EndProcess(u32),
}

impl Task {
    /// Arguments de la relance.
    pub fn args(&self) -> Vec<String> {
        let mut a = vec![ARG.to_string()];
        match self {
            Task::FirewallRemove => a.push("firewall-remove".into()),
            Task::FirewallPxe(port) => a.extend(["firewall-pxe".into(), port.to_string()]),
            Task::StopService(name) => a.extend(["stop-service".into(), name.clone()]),
            Task::EndProcess(pid) => a.extend(["end-process".into(), pid.to_string()]),
        }
        a
    }

    /// Action lue sur la ligne de commande ; `None` si absente ou invalide.
    pub fn parse(args: &[String]) -> Option<Task> {
        let at = args.iter().position(|a| a == ARG)?;
        let value = args.get(at + 2).map(String::as_str);
        match args.get(at + 1)?.as_str() {
            "firewall-remove" => Some(Task::FirewallRemove),
            "firewall-pxe" => value?.parse().ok().filter(|p| *p > 0).map(Task::FirewallPxe),
            "stop-service" => value.filter(|n| crate::server::pxe::ports::valid_service_name(n)).map(|n| Task::StopService(n.to_string())),
            "end-process" => value?.parse().ok().filter(|p| crate::server::pxe::ports::killable(*p)).map(Task::EndProcess),
            _ => None,
        }
    }
}

/// Fait l'action par l'API Windows (instance déjà administrateur).
#[cfg(windows)]
fn execute(task: &Task) -> Result<(), String> {
    use crate::server::pxe::ports;
    match task {
        Task::FirewallRemove => crate::firewall::admin_remove(),
        Task::FirewallPxe(port) => crate::firewall::admin_pxe(*port),
        Task::StopService(name) => ports::admin_stop_service(name),
        Task::EndProcess(pid) => ports::admin_end_process(*pid),
    }
}

/// Fait l'action : sur place si le programme est administrateur, sinon dans une instance
/// relancée en administrateur (fenêtre UAC). [`rusty_core::elevate::CANCELLED`] si refusé.
#[cfg(windows)]
pub fn run(task: &Task) -> Result<(), String> {
    if rusty_core::elevate::is_elevated() {
        execute(task)
    } else {
        rusty_core::elevate::run_elevated_and_wait(&task.args())
    }
}

/// Instance administrateur : si la ligne de commande demande une action, la fait et
/// renvoie le code de sortie (0 = réussite). `None` : démarrage normal.
#[cfg(windows)]
pub fn serve_args(args: &[String]) -> Option<i32> {
    if !args.iter().any(|a| a == ARG) {
        return None;
    }
    let Some(task) = Task::parse(args) else {
        log::warn!("Action administrateur invalide");
        return Some(2);
    };
    Some(match execute(&task) {
        Ok(()) => 0,
        Err(e) => {
            log::warn!("Action administrateur {task:?} : {e}");
            1
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_round_trip_through_arguments() {
        for t in [Task::FirewallRemove, Task::FirewallPxe(8069), Task::StopService("SharedAccess".into()), Task::EndProcess(1234)] {
            assert_eq!(Task::parse(&t.args()), Some(t));
        }
    }

    #[test]
    fn invalid_arguments_are_refused() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(Task::parse(&a(&["x"])), None);
        assert_eq!(Task::parse(&a(&[ARG, "format-disk"])), None);
        assert_eq!(Task::parse(&a(&[ARG, "firewall-pxe", "0"])), None);
        assert_eq!(Task::parse(&a(&[ARG, "firewall-pxe", "70000"])), None);
        assert_eq!(Task::parse(&a(&[ARG, "stop-service", "a b"])), None);
        assert_eq!(Task::parse(&a(&[ARG, "stop-service", "x';calc"])), None);
        assert_eq!(Task::parse(&a(&[ARG, "end-process", "4"])), None, "processus système");
        assert_eq!(Task::parse(&a(&[ARG, "end-process", &std::process::id().to_string()])), None, "soi-même");
    }
}
