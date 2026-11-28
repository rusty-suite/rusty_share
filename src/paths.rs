//! Résolution sûre d'un chemin demandé dans un partage.
//!
//! Toute adresse reçue du réseau est hostile par défaut : `..`, chemins absolus, lecteurs
//! Windows (`C:`), flux alternatifs (`fichier:flux`), noms réservés et liens symboliques
//! qui sortent du partage sont refusés. Le résultat est toujours à l'intérieur du dossier
//! partagé, vérifié après résolution des liens.

use std::path::{Component, Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum PathError {
    /// Chemin malformé ou tentative de sortie du partage.
    Forbidden,
    /// Le dossier partagé lui-même n'existe plus (clé USB retirée…).
    ShareMissing,
}

/// Découpe et vérifie un chemin relatif d'adresse (déjà décodé, séparateur `/`).
pub fn clean_parts(rel: &str) -> Result<Vec<String>, PathError> {
    let mut parts = Vec::new();
    for p in rel.split('/') {
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." || p.contains('\\') || p.contains(':') || p.contains('\0') || p.chars().any(char::is_control) {
            return Err(PathError::Forbidden);
        }
        parts.push(p.to_string());
    }
    Ok(parts)
}

/// Chemin réel d'un élément du partage. `must_exist = false` pour un fichier ou dossier
/// à créer : son parent doit alors exister et être dans le partage.
pub fn resolve(root: &Path, rel: &str, must_exist: bool) -> Result<PathBuf, PathError> {
    let root = root.canonicalize().map_err(|_| PathError::ShareMissing)?;
    let parts = clean_parts(rel)?;
    let mut target = root.clone();
    for p in &parts {
        target.push(p);
    }
    if target.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PathError::Forbidden);
    }
    let checked = if must_exist || target.exists() {
        target.canonicalize().map_err(|_| PathError::Forbidden)?
    } else {
        let parent = target.parent().ok_or(PathError::Forbidden)?.canonicalize().map_err(|_| PathError::Forbidden)?;
        parent.join(target.file_name().ok_or(PathError::Forbidden)?)
    };
    // Après résolution des liens symboliques, on doit toujours être dans le partage.
    if checked.starts_with(&root) { Ok(checked) } else { Err(PathError::Forbidden) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Arborescence de test propre à chaque test (les tests tournent en parallèle).
    fn tree(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("rusty_share_paths_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("docs/sub")).unwrap();
        std::fs::write(root.join("docs/a.txt"), b"a").unwrap();
        root
    }

    #[test]
    fn normal_paths_resolve_inside() {
        let root = tree("normal");
        let p = resolve(&root, "docs/a.txt", true).unwrap();
        assert!(p.ends_with("a.txt"));
        assert!(resolve(&root, "/docs//sub/", true).is_ok());
        assert!(resolve(&root, "", true).is_ok());
        let new = resolve(&root, "docs/new.txt", false).unwrap();
        assert!(new.ends_with("new.txt"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn escapes_are_refused() {
        let root = tree("escape");
        for bad in ["../x", "docs/../../x", "docs/..", "C:/Windows", "docs\\..\\..", "a:stream", "x\0y"] {
            assert_eq!(resolve(&root, bad, false), Err(PathError::Forbidden), "{bad}");
        }
        assert_eq!(resolve(&root, "absent/new.txt", false), Err(PathError::Forbidden));
        assert_eq!(resolve(&root, "absent.txt", true), Err(PathError::Forbidden));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn missing_share_is_reported() {
        assert_eq!(resolve(Path::new("/chemin/qui/nexiste/pas"), "x", true), Err(PathError::ShareMissing));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_leaving_the_share_are_refused() {
        let root = tree("symlink");
        std::os::unix::fs::symlink("/etc", root.join("docs/evil")).unwrap();
        assert_eq!(resolve(&root, "docs/evil/passwd", true), Err(PathError::Forbidden));
        let _ = std::fs::remove_dir_all(root);
    }
}
