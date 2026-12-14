//! Règles du pare-feu Windows créées pour Rusty Share.
//!
//! Quand l'utilisateur accepte l'invite « Autoriser l'accès » au premier démarrage du
//! serveur, Windows crée une règle liée au chemin du programme ; elle reste après la
//! suppression du programme. Ce module la retrouve et propose de la retirer.
//!
//! Sécurité : seules les règles dont le programme est EXACTEMENT cet exécutable sont
//! lues ou supprimées, jamais celles d'un autre programme. L'API du pare-feu supprime une
//! règle par son nom : un nom porté aussi par une règle d'un autre programme n'est jamais
//! supprimé (voir [`removable_names`]).
//!
//! Lecture et modifications passent par l'API COM du pare-feu (`INetFwPolicy2`), sans
//! lancer PowerShell ni `netsh` (les antivirus signalent ces lancements). Les
//! modifications demandent les droits administrateur : le programme se relance lui-même
//! en administrateur pour cette seule action (voir `admin_task`), ce qui garde le serveur
//! et l'interface intacts.
//!
//! Démarrage réseau (PXE) : deux règles entrantes nommées [`PXE_RULE_PREFIX`]… sont créées
//! au premier lancement du PXE (UDP 67, 69, 4011 et TCP du port HTTP), liées elles aussi à
//! l'exécutable : l'invite automatique de Windows ne couvre souvent que les réseaux privés,
//! et un poste qui démarre par le réseau doit joindre ces ports quel que soit le profil.
// Hors Windows, ce module ne sert qu'aux tests.
#![cfg_attr(not(windows), allow(dead_code))]

use std::path::Path;

/// Règle de pare-feu liée à l'exécutable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    pub name: String,
    pub display: String,
    /// `Inbound` ou `Outbound`.
    pub direction: String,
    /// `Allow` ou `Block`.
    pub action: String,
    pub enabled: bool,
}

/// Résultat de la suppression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    /// L'utilisateur a refusé la fenêtre UAC (ou l'élévation a échoué).
    Denied,
    /// Des règles subsistent après la commande.
    Remaining(usize),
    Failed(String),
}

/// Chemin sans préfixe `\\?\` (présent sur certains chemins canonisés de Windows).
pub fn plain_path(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// Même programme : comparaison sans casse (Windows ignore la casse des chemins).
pub fn same_program(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Chemin de programme d'une règle avec ses variables (`%SystemRoot%\…`) remplacées par
/// `lookup` ; une variable inconnue reste telle quelle.
pub fn expand_vars(path: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        let Some(len) = rest[start + 1..].find('%') else { break };
        let name = &rest[start + 1..start + 1 + len];
        out.push_str(&rest[..start]);
        match lookup(name).filter(|_| !name.is_empty()) {
            Some(v) => out.push_str(&v),
            None => out.push_str(&rest[start..start + len + 2]),
        }
        rest = &rest[start + len + 2..];
    }
    out.push_str(rest);
    out
}

/// Règle à retirer avant de créer celles du PXE : ancienne règle PXE (autre port) ou
/// blocage entrant (invite de Windows refusée) ; un blocage l'emporte toujours sur une
/// autorisation.
pub fn pxe_stale(r: &FirewallRule) -> bool {
    r.display.starts_with(PXE_RULE_PREFIX) || (r.direction == "Inbound" && r.action == "Block")
}

/// Noms supprimables sans toucher un autre programme : `rules` = toutes les règles du
/// pare-feu (règle, programme) ; on garde les noms de `wanted` (règles de `exe`) que seules
/// des règles de `exe` portent.
pub fn removable_names(rules: &[(FirewallRule, String)], exe: &str, wanted: impl Fn(&FirewallRule) -> bool) -> Vec<String> {
    let mut names: Vec<String> = rules.iter().filter(|(r, app)| same_program(app, exe) && wanted(r)).map(|(r, _)| r.display.clone()).collect();
    names.sort();
    names.dedup();
    names.retain(|n| rules.iter().filter(|(r, _)| &r.display == n).all(|(_, app)| same_program(app, exe)));
    names
}

/// Début du nom des règles du démarrage réseau.
pub const PXE_RULE_PREFIX: &str = "Rusty Share PXE";

/// Noms des deux règles du PXE : ports UDP fixes, port HTTP (réglable, dans le nom pour
/// qu'un changement de port recrée la règle).
pub fn pxe_rule_names(http_port: u16) -> [String; 2] {
    [format!("{PXE_RULE_PREFIX} (UDP 67, 69, 4011)"), format!("{PXE_RULE_PREFIX} (TCP {http_port})")]
}

/// Les règles du PXE pour ce port existent, actives, entrantes et autorisantes.
pub fn pxe_ready(rules: &[FirewallRule], http_port: u16) -> bool {
    pxe_rule_names(http_port).iter().all(|n| rules.iter().any(|r| &r.display == n && r.enabled && r.direction == "Inbound" && r.action == "Allow"))
}

#[cfg(windows)]
mod sys {
    use super::*;
    use windows::core::{Interface, IUnknown, BSTR, VARIANT};
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::{VT_DISPATCH, VT_UNKNOWN};

    /// COM initialisé pour le fil courant le temps d'un appel (libéré seulement si
    /// c'est cet appel qui l'a initialisé).
    struct Com(bool);

    impl Com {
        fn init() -> Self {
            // SAFETY : appariée avec CoUninitialize dans Drop si elle a réussi.
            Com(unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok())
        }
    }

    impl Drop for Com {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY : CoInitializeEx a réussi sur ce fil.
                unsafe { CoUninitialize() };
            }
        }
    }

    fn err(e: windows::core::Error) -> String {
        e.message()
    }

    fn rules() -> Result<INetFwRules, String> {
        // SAFETY : objet COM créé et utilisé sur ce fil, COM initialisé par l'appelant.
        unsafe {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).map_err(err)?;
            policy.Rules().map_err(err)
        }
    }

    /// Toutes les règles du pare-feu : (règle, programme).
    fn list(rules: &INetFwRules) -> Result<Vec<(FirewallRule, String)>, String> {
        let mut out = Vec::new();
        // SAFETY : énumération COM standard ; chaque VARIANT reçu est un objet règle.
        unsafe {
            let en: IEnumVARIANT = rules._NewEnum().map_err(err)?.cast().map_err(err)?;
            loop {
                let mut v = [VARIANT::default()];
                let mut got = 0u32;
                let _ = en.Next(&mut v, &mut got);
                if got == 0 {
                    break;
                }
                // Chaque règle arrive en VT_DISPATCH (que `IUnknown::try_from` refuse) : on lit
                // le pointeur d'objet, commun à VT_DISPATCH et VT_UNKNOWN.
                let raw = v[0].as_raw();
                let vt = raw.Anonymous.Anonymous.vt;
                if vt != VT_DISPATCH.0 && vt != VT_UNKNOWN.0 {
                    continue;
                }
                let ptr = raw.Anonymous.Anonymous.Anonymous.punkVal;
                let Some(Ok(rule)) = IUnknown::from_raw_borrowed(&ptr).map(|u| u.cast::<INetFwRule>()) else { continue };
                let app = expand_vars(&rule.ApplicationName().map(|b| b.to_string()).unwrap_or_default(), |v| std::env::var(v).ok());
                let display = rule.Name().map(|b| b.to_string()).unwrap_or_default();
                let direction = if rule.Direction().ok() == Some(NET_FW_RULE_DIR_IN) { "Inbound" } else { "Outbound" };
                let action = if rule.Action().ok() == Some(NET_FW_ACTION_ALLOW) { "Allow" } else { "Block" };
                let enabled = rule.Enabled().is_ok_and(|e| e == VARIANT_TRUE);
                out.push((FirewallRule { name: display.clone(), display, direction: direction.into(), action: action.into(), enabled }, app));
            }
        }
        Ok(out)
    }

    pub fn detect(exe: &Path) -> Result<Vec<FirewallRule>, String> {
        let _com = Com::init();
        let exe = plain_path(exe);
        // Objets COM en variables locales : libérés avant `_com` (une valeur temporaire de
        // l'expression finale le serait après, une fois COM fermé).
        let rules = rules()?;
        let mine = list(&rules)?.into_iter().filter(|(_, app)| same_program(app, &exe)).map(|(r, _)| r).collect();
        Ok(mine)
    }

    /// Supprime les règles de `exe` choisies par `wanted` (droits administrateur requis).
    fn remove_where(rules: &INetFwRules, exe: &str, wanted: impl Fn(&FirewallRule) -> bool) -> Result<(), String> {
        let all = list(rules)?;
        for name in removable_names(&all, exe, wanted) {
            let count = all.iter().filter(|(r, _)| r.display == name).count();
            // Une suppression par règle portant ce nom (toutes sont à cet exécutable).
            for _ in 0..count {
                // SAFETY : appel COM synchrone.
                unsafe { rules.Remove(&BSTR::from(name.as_str())) }.map_err(err)?;
            }
        }
        Ok(())
    }

    fn add_rule(rules: &INetFwRules, exe: &str, name: &str, protocol: i32, ports: &str) -> Result<(), String> {
        // SAFETY : objet règle créé, rempli puis ajouté sur ce fil.
        unsafe {
            let r: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).map_err(err)?;
            r.SetName(&BSTR::from(name)).map_err(err)?;
            r.SetApplicationName(&BSTR::from(exe)).map_err(err)?;
            r.SetProtocol(protocol).map_err(err)?;
            r.SetLocalPorts(&BSTR::from(ports)).map_err(err)?;
            r.SetDirection(NET_FW_RULE_DIR_IN).map_err(err)?;
            r.SetAction(NET_FW_ACTION_ALLOW).map_err(err)?;
            r.SetProfiles(NET_FW_PROFILE2_ALL.0).map_err(err)?;
            r.SetEnabled(VARIANT_TRUE).map_err(err)?;
            rules.Add(&r).map_err(err)
        }
    }

    /// Instance administrateur : retire toutes les règles de cet exécutable.
    pub fn admin_remove() -> Result<(), String> {
        let _com = Com::init();
        let exe = plain_path(&std::env::current_exe().map_err(|e| e.to_string())?);
        let rules = rules()?;
        let result = remove_where(&rules, &exe, |_| true);
        result
    }

    /// Instance administrateur : remplace les règles du PXE de cet exécutable par celles
    /// du port `http_port`, sur tous les profils réseau.
    pub fn admin_pxe(http_port: u16) -> Result<(), String> {
        let _com = Com::init();
        let exe = plain_path(&std::env::current_exe().map_err(|e| e.to_string())?);
        let rules = rules()?;
        remove_where(&rules, &exe, pxe_stale)?;
        let [udp, tcp] = pxe_rule_names(http_port);
        add_rule(&rules, &exe, &udp, NET_FW_IP_PROTOCOL_UDP.0, "67,69,4011")?;
        let result = add_rule(&rules, &exe, &tcp, NET_FW_IP_PROTOCOL_TCP.0, &http_port.to_string());
        result
    }

    pub fn ensure_pxe(exe: &Path, http_port: u16) -> Result<bool, String> {
        if detect(exe).is_ok_and(|r| pxe_ready(&r, http_port)) {
            return Ok(false);
        }
        crate::admin_task::run(&crate::admin_task::Task::FirewallPxe(http_port))?;
        if detect(exe).is_ok_and(|r| pxe_ready(&r, http_port)) {
            Ok(true)
        } else {
            Err("règles non créées".into())
        }
    }

    pub fn remove(exe: &Path) -> RemoveOutcome {
        match crate::admin_task::run(&crate::admin_task::Task::FirewallRemove) {
            Err(e) if e == rusty_core::elevate::CANCELLED => RemoveOutcome::Denied,
            Err(e) => RemoveOutcome::Failed(e),
            Ok(()) => match detect(exe) {
                Ok(left) if left.is_empty() => RemoveOutcome::Removed,
                Ok(left) => RemoveOutcome::Remaining(left.len()),
                Err(e) => RemoveOutcome::Failed(e),
            },
        }
    }
}

/// Hors Windows, ce programme ne crée aucune règle de pare-feu.
#[cfg(not(windows))]
mod sys {
    use super::*;
    pub fn detect(_exe: &Path) -> Result<Vec<FirewallRule>, String> {
        Ok(vec![])
    }
    pub fn remove(_exe: &Path) -> RemoveOutcome {
        RemoveOutcome::Removed
    }
    pub fn ensure_pxe(_exe: &Path, _http_port: u16) -> Result<bool, String> {
        Ok(false)
    }
}

/// Actions de l'instance administrateur (voir `admin_task`).
#[cfg(windows)]
pub use sys::{admin_pxe, admin_remove};

/// Crée les règles du PXE si elles manquent (fenêtre UAC) ; `Ok(true)` si elles viennent
/// d'être créées. Hors Windows : rien (voir `server::pxe::host`).
pub fn ensure_pxe(exe: &Path, http_port: u16) -> Result<bool, String> {
    sys::ensure_pxe(exe, http_port)
}

/// Règles du pare-feu liées à cet exécutable (vide si aucune).
pub fn detect(exe: &Path) -> Result<Vec<FirewallRule>, String> {
    sys::detect(exe)
}

/// Retire les règles liées à cet exécutable (demande les droits administrateur si besoin).
pub fn remove(exe: &Path) -> RemoveOutcome {
    sys::remove(exe)
}

/// `true` si la gestion du pare-feu a un sens sur ce système.
pub const SUPPORTED: bool = cfg!(windows);

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(display: &str, direction: &str, action: &str) -> FirewallRule {
        FirewallRule { name: display.into(), display: display.into(), direction: direction.into(), action: action.into(), enabled: true }
    }

    #[test]
    fn pxe_rules_are_checked_for_this_port() {
        let [udp, tcp] = pxe_rule_names(8069);
        let allow = |n: &str| rule(n, "Inbound", "Allow");
        assert!(pxe_ready(&[allow(&udp), allow(&tcp)], 8069));
        assert!(!pxe_ready(&[allow(&udp), allow(&tcp)], 8070), "port changé : règle à recréer");
        assert!(!pxe_ready(&[allow(&udp)], 8069));
    }

    #[test]
    fn stale_rules_before_pxe_creation() {
        assert!(pxe_stale(&rule("Rusty Share PXE (TCP 8070)", "Inbound", "Allow")));
        assert!(pxe_stale(&rule("rusty_share.exe", "Inbound", "Block")));
        assert!(!pxe_stale(&rule("rusty_share.exe", "Inbound", "Allow")));
        assert!(!pxe_stale(&rule("rusty_share.exe", "Outbound", "Block")));
    }

    #[test]
    fn only_names_owned_by_this_program_are_removed() {
        let exe = r"C:\Apps\rusty_share.exe";
        let rules = vec![
            (rule("rusty_share.exe", "Inbound", "Allow"), r"c:\apps\RUSTY_SHARE.exe".to_string()),
            (rule("rusty_share.exe", "Inbound", "Allow"), exe.to_string()),
            // Même nom porté par un autre programme : ce nom n'est jamais supprimé.
            (rule("Partagé", "Inbound", "Allow"), exe.to_string()),
            (rule("Partagé", "Inbound", "Allow"), r"C:\Autre\autre.exe".to_string()),
            (rule("Autre", "Inbound", "Allow"), r"C:\Autre\autre.exe".to_string()),
        ];
        assert_eq!(removable_names(&rules, exe, |_| true), vec!["rusty_share.exe".to_string()]);
        assert!(removable_names(&rules, exe, pxe_stale).is_empty());
    }

    #[test]
    fn rule_program_variables_are_expanded() {
        let env = |v: &str| (v.eq_ignore_ascii_case("SystemRoot")).then(|| r"C:\Windows".to_string());
        assert_eq!(expand_vars(r"%SystemRoot%\system32\svchost.exe", env), r"C:\Windows\system32\svchost.exe");
        assert_eq!(expand_vars(r"%Inconnue%\a.exe", env), r"%Inconnue%\a.exe");
        assert_eq!(expand_vars("100%", env), "100%");
        assert_eq!(expand_vars(r"C:\a.exe", env), r"C:\a.exe");
    }

    #[test]
    fn verbatim_prefix_is_removed() {
        assert_eq!(plain_path(Path::new(r"\\?\C:\app.exe")), r"C:\app.exe");
        assert_eq!(plain_path(Path::new(r"C:\app.exe")), r"C:\app.exe");
    }

    /// Machine réelle : lecture du pare-feu par COM, sans droits ; Windows a des règles
    /// pour ses propres services (svchost).
    #[cfg(windows)]
    #[test]
    fn real_firewall_is_readable() {
        let rules = detect(Path::new(r"C:\Windows\System32\svchost.exe")).unwrap();
        assert!(!rules.is_empty());
        assert!(rules.iter().all(|r| !r.display.is_empty() && (r.direction == "Inbound" || r.direction == "Outbound")));
    }
}
