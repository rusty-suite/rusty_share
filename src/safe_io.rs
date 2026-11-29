//! Écriture sûre et sauvegarde des fichiers de données de l'utilisateur.
//!
//! Pourquoi : un fichier illisible (corrompu, format d'une version future) ne doit
//! jamais être écrasé silencieusement par des valeurs par défaut à la prochaine
//! sauvegarde : on en garde une copie `<nom>.bak-<date>` et on prévient l'utilisateur.
use std::path::{Path, PathBuf};

/// Copie un fichier illisible vers `<nom>.bak-<AAAA-MM-JJ>` (`-2`, `-3`… si une copie
/// différente existe déjà ce jour-là). Idempotent : une copie identique est réutilisée.
pub fn backup_unreadable(path: &Path) -> Option<PathBuf> {
    let content = std::fs::read(path).ok()?;
    let date = today_utc();
    for n in 1..100 {
        let suffix = if n == 1 { date.clone() } else { format!("{date}-{n}") };
        let mut name = path.file_name()?.to_os_string();
        name.push(format!(".bak-{suffix}"));
        let dest = path.with_file_name(name);
        match std::fs::read(&dest) {
            Ok(existing) if existing == content => return Some(dest),
            Ok(_) => continue,
            Err(_) => return std::fs::write(&dest, &content).ok().map(|_| dest),
        }
    }
    None
}

/// Date du jour (UTC) `AAAA-MM-JJ`, sans dépendance supplémentaire (algorithme de Howard Hinnant).
fn today_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Écrit via un fichier temporaire puis renomme : une coupure en cours d'écriture ne
/// laisse jamais un fichier de données tronqué.
pub fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_date_a_le_bon_format() {
        let d = today_utc();
        assert_eq!(d.len(), 10);
        assert!(d.starts_with("20"));
    }

    #[test]
    fn sauvegarde_idempotente() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("share.toml");
        std::fs::write(&f, "illisible").unwrap();
        let a = backup_unreadable(&f).unwrap();
        assert_eq!(a, backup_unreadable(&f).unwrap());
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "illisible");
        std::fs::write(&f, "autre").unwrap();
        let c = backup_unreadable(&f).unwrap();
        assert_ne!(a, c);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "illisible");
    }

    #[test]
    fn ecriture_atomique_remplace_sans_reste() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x");
        write_atomic(&f, b"a").unwrap();
        write_atomic(&f, b"b").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"b");
        assert!(!d.path().join("x.tmp").exists());
    }
}
