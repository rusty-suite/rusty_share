//! Règles du pare-feu Windows créées pour Rusty Share.
//!
//! Quand l'utilisateur accepte l'invite « Autoriser l'accès » au premier démarrage du
//! serveur, Windows crée une règle liée au chemin du programme ; elle reste après la
//! suppression du programme. Ce module la retrouve et propose de la retirer.
//!
//! Sécurité : seules les règles dont le programme est EXACTEMENT cet exécutable sont
//! lues ou supprimées, jamais celles d'un autre programme. Le filtre est refait côté
//! PowerShell au moment de la suppression (pas de noms de règles transmis, donc pas
//! de caractère générique `*` qui élargirait la suppression).
//!
//! La détection passe par PowerShell (sortie indépendante de la langue de Windows,
//! contrairement à `netsh`). La suppression demande les droits administrateur : plutôt
//! que de relancer toute l'application, une petite commande élevée est lancée (fenêtre
//! UAC), ce qui garde le serveur et l'interface intacts.
//!
//! Démarrage réseau (PXE) : deux règles entrantes nommées [`PXE_RULE_PREFIX`]… sont créées
//! au premier lancement du PXE (UDP 67, 69, 4011 et TCP du port HTTP), liées elles aussi à
//! l'exécutable : l'invite automatique de Windows ne couvre souvent que les réseaux privés,
//! et un poste qui démarre par le réseau doit joindre ces ports quel que soit le profil.
// Hors Windows, les fonctions PowerShell ne servent qu'aux tests : sans cette
// autorisation, rustc 1.94 plante en émettant l'avertissement « code inutilisé ».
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

/// Chaîne PowerShell entre apostrophes : les apostrophes sont doublées, le chemin ne
/// peut donc pas sortir de la chaîne.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Chemin sans préfixe `\\?\` (présent sur certains chemins canonisés de Windows).
pub fn plain_path(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// Début commun des deux scripts : règles dont le programme est exactement `exe`.
fn filter_script(exe: &str) -> String {
    format!("$p = {}; Get-NetFirewallApplicationFilter | Where-Object {{ $_.Program -ieq $p }} | Get-NetFirewallRule", ps_quote(exe))
}

/// Script de détection : une ligne par règle, champs séparés par une tabulation.
pub fn detect_script(exe: &str) -> String {
    // Sortie en UTF-8 : les noms de règles peuvent contenir des accents.
    format!(
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8; {} | ForEach-Object {{ \"$($_.Name)`t$($_.DisplayName)`t$($_.Direction)`t$($_.Action)`t$($_.Enabled)\" }}",
        filter_script(exe)
    )
}

/// Script de suppression des règles de l'exécutable.
pub fn remove_script(exe: &str) -> String {
    format!("{} | Remove-NetFirewallRule", filter_script(exe))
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

/// Script (élevé) qui remplace les règles du PXE de cet exécutable par les deux règles du
/// port `http_port`, sur tous les profils réseau. Les règles entrantes **de blocage** de cet
/// exécutable (invite de Windows refusée) sont retirées aussi : un blocage l'emporte toujours
/// sur une autorisation.
pub fn pxe_add_script(exe: &str, http_port: u16) -> String {
    let [udp, tcp] = pxe_rule_names(http_port);
    let prefix = ps_quote(&format!("{PXE_RULE_PREFIX}*"));
    let add = |name: &str, proto: &str, ports: &str| {
        format!("New-NetFirewallRule -DisplayName {} -Direction Inbound -Action Allow -Protocol {proto} -LocalPort {ports} -Program $p -Profile Any | Out-Null", ps_quote(name))
    };
    format!(
        "{} | Where-Object {{ $_.DisplayName -like {prefix} -or ($_.Direction -eq 'Inbound' -and $_.Action -eq 'Block') }} | Remove-NetFirewallRule; {}; {}",
        filter_script(exe),
        add(&udp, "UDP", "67,69,4011"),
        add(&tcp, "TCP", &http_port.to_string())
    )
}

/// Lit la sortie du script de détection.
pub fn parse_rules(output: &str) -> Vec<FirewallRule> {
    output
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.trim_end_matches('\r').split('\t').collect();
            (f.len() == 5 && !f[0].is_empty()).then(|| FirewallRule {
                name: f[0].to_string(),
                display: f[1].to_string(),
                direction: f[2].to_string(),
                action: f[3].to_string(),
                enabled: f[4].eq_ignore_ascii_case("true"),
            })
        })
        .collect()
}

/// Script encodé pour `-EncodedCommand` (UTF-16 little-endian en base64) : aucun
/// problème de guillemets entre les deux processus.
pub fn encode_command(script: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(windows)]
mod sys {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn powershell() -> Command {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive"]).creation_flags(CREATE_NO_WINDOW);
        c
    }

    pub fn is_elevated() -> bool {
        // `net session` n'aboutit qu'avec les droits administrateur.
        Command::new("net").arg("session").creation_flags(CREATE_NO_WINDOW).output().map(|o| o.status.success()).unwrap_or(false)
    }

    pub fn detect(exe: &Path) -> Result<Vec<FirewallRule>, String> {
        let out = powershell().args(["-EncodedCommand", &encode_command(&detect_script(&plain_path(exe)))]).output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(parse_rules(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Exécute `script` avec les droits administrateur (fenêtre UAC si besoin).
    fn run_admin(script: &str) -> std::io::Result<std::process::ExitStatus> {
        if is_elevated() {
            powershell().args(["-EncodedCommand", &encode_command(script)]).status()
        } else {
            // Une seule commande est élevée (fenêtre UAC), le script lui est transmis encodé.
            let wrapper = format!(
                "$p = Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','{}'; exit $p.ExitCode",
                encode_command(script)
            );
            powershell().args(["-EncodedCommand", &encode_command(&wrapper)]).status()
        }
    }

    pub fn ensure_pxe(exe: &Path, http_port: u16) -> Result<bool, String> {
        if detect(exe).is_ok_and(|r| pxe_ready(&r, http_port)) {
            return Ok(false);
        }
        match run_admin(&pxe_add_script(&plain_path(exe), http_port)) {
            Ok(s) if s.success() && detect(exe).is_ok_and(|r| pxe_ready(&r, http_port)) => Ok(true),
            Ok(_) => Err("règles non créées (droits refusés ?)".into()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn remove(exe: &Path) -> RemoveOutcome {
        let status = run_admin(&remove_script(&plain_path(exe)));
        match status {
            // Refus de l'UAC : Start-Process échoue, PowerShell sort en erreur.
            Ok(s) if !s.success() => RemoveOutcome::Denied,
            Ok(_) => match detect(exe) {
                Ok(left) if left.is_empty() => RemoveOutcome::Removed,
                Ok(left) => RemoveOutcome::Remaining(left.len()),
                Err(e) => RemoveOutcome::Failed(e),
            },
            Err(e) => RemoveOutcome::Failed(e.to_string()),
        }
    }
}

/// Hors Windows, ce programme ne crée aucune règle de pare-feu.
#[cfg(not(windows))]
mod sys {
    use super::*;
    pub fn is_elevated() -> bool {
        false
    }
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

    #[test]
    fn rules_are_parsed_from_tab_separated_lines() {
        let out = "{AB-1}\trusty_share.exe\tInbound\tAllow\tTrue\r\nTCP Query User{X}C:\\a\\rusty_share.exe\trusty_share.exe\tInbound\tBlock\tFalse\r\nligne invalide\r\n\r\n";
        let rules = parse_rules(out);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0], FirewallRule { name: "{AB-1}".into(), display: "rusty_share.exe".into(), direction: "Inbound".into(), action: "Allow".into(), enabled: true });
        assert!(!rules[1].enabled && rules[1].action == "Block");
        assert!(parse_rules("").is_empty());
    }

    #[test]
    fn pxe_rules_are_checked_and_created_for_this_program_only() {
        let rule = |display: &str, action: &str| FirewallRule { name: "x".into(), display: display.into(), direction: "Inbound".into(), action: action.into(), enabled: true };
        let [udp, tcp] = pxe_rule_names(8069);
        assert!(pxe_ready(&[rule(&udp, "Allow"), rule(&tcp, "Allow")], 8069));
        assert!(!pxe_ready(&[rule(&udp, "Allow"), rule(&tcp, "Allow")], 8070), "port changé : règle à recréer");
        assert!(!pxe_ready(&[rule(&udp, "Allow")], 8069));
        let s = pxe_add_script(r"C:\o'k\rusty_share.exe", 8069);
        assert!(s.starts_with(r"$p = 'C:\o''k\rusty_share.exe';"), "{s}");
        assert!(s.contains("-Protocol UDP -LocalPort 67,69,4011 -Program $p -Profile Any") && s.contains("-Protocol TCP -LocalPort 8069 -Program $p"), "{s}");
    }

    #[test]
    fn exe_path_cannot_break_out_of_the_powershell_string() {
        assert_eq!(ps_quote("C:\\Users\\o'brien\\app.exe"), "'C:\\Users\\o''brien\\app.exe'");
        let s = remove_script("C:\\x'; Remove-NetFirewallRule -All; '");
        // L'apostrophe injectée est doublée : tout le chemin reste une seule chaîne.
        assert!(s.starts_with("$p = 'C:\\x''; Remove-NetFirewallRule -All; ''';"));
    }

    #[test]
    fn scripts_filter_on_the_exact_program_only() {
        let s = remove_script("C:\\app.exe");
        assert!(s.contains("-ieq $p") && !s.contains("-like") && !s.contains("-All"));
        assert!(s.ends_with("Remove-NetFirewallRule"));
        assert!(detect_script("C:\\app.exe").contains("ForEach-Object"));
    }

    #[test]
    fn encoded_command_is_utf16_base64() {
        // « a » en UTF-16LE = 61 00 -> "YQA=".
        assert_eq!(encode_command("a"), "YQA=");
    }

    #[test]
    fn verbatim_prefix_is_removed() {
        assert_eq!(plain_path(Path::new(r"\\?\C:\app.exe")), r"C:\app.exe");
        assert_eq!(plain_path(Path::new(r"C:\app.exe")), r"C:\app.exe");
    }
}
