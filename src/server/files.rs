//! Opérations sur les fichiers d'un partage depuis la vue web : déplacer, renommer,
//! noms libres, copie de repli entre disques.
//!
//! Toute opération part d'un chemin RELATIF reçu du réseau (hostile par défaut) et passe
//! par `crate::paths` : on ne sort jamais du dossier partagé. Les liens symboliques ne
//! sont jamais déplacés ni supprimés (l'opération s'appliquerait à leur cible).

use crate::paths::{clean_parts, resolve, PathError};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FsError {
    /// Chemin refusé (sortie du partage, lien symbolique, racine).
    Forbidden,
    NotFound,
    /// La destination existe déjà.
    Conflict,
    /// Opération absurde (dossier déplacé dans lui-même, nom vide).
    Invalid,
    Io,
}

impl From<PathError> for FsError {
    fn from(e: PathError) -> Self {
        match e {
            PathError::Forbidden => FsError::Forbidden,
            PathError::ShareMissing => FsError::NotFound,
        }
    }
}

/// Segments d'un chemin relatif, joints par `/` (forme canonique stockée dans les journaux).
pub fn join_rel(parent: &str, name: &str) -> String {
    let mut parts = clean_parts(parent).unwrap_or_default();
    parts.push(name.to_string());
    parts.join("/")
}

/// Dossier parent d'un chemin relatif (`""` pour la racine du partage).
pub fn parent_rel(rel: &str) -> String {
    let mut parts = clean_parts(rel).unwrap_or_default();
    parts.pop();
    parts.join("/")
}

/// Nom du dernier segment.
pub fn file_name_of(rel: &str) -> Option<String> {
    clean_parts(rel).ok().and_then(|p| p.last().cloned())
}

/// Élément existant du partage (jamais la racine, jamais un lien symbolique).
/// Le chemin renvoyé est celui de l'élément lui-même, vérifié à l'intérieur du partage.
pub fn item_path(root: &Path, rel: &str) -> Result<PathBuf, FsError> {
    let parts = clean_parts(rel).map_err(FsError::from)?;
    if parts.is_empty() {
        return Err(FsError::Forbidden);
    }
    // Vérifie l'appartenance au partage après résolution des liens.
    resolve(root, rel, true)?;
    let mut lexical = root.canonicalize().map_err(|_| FsError::NotFound)?;
    for p in &parts {
        lexical.push(p);
    }
    let meta = std::fs::symlink_metadata(&lexical).map_err(|_| FsError::NotFound)?;
    if meta.file_type().is_symlink() {
        return Err(FsError::Forbidden);
    }
    Ok(lexical)
}

/// Dossier existant du partage (la racine est permise).
pub fn dir_path(root: &Path, rel: &str) -> Result<PathBuf, FsError> {
    let p = resolve(root, rel, true)?;
    if p.is_dir() { Ok(p) } else { Err(FsError::NotFound) }
}

/// Premier nom libre dans `dir` : `a.txt`, `a (2).txt`, `a (3).txt`…
pub fn unique_name(dir: &Path, name: &str) -> String {
    let free = |n: &str| std::fs::symlink_metadata(dir.join(n)).is_err();
    if free(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..).map(|i| format!("{stem} ({i}){ext}")).find(|n| free(n)).unwrap_or_else(|| name.to_string())
}

/// Déplace (ou renomme) `src_rel` vers `dst_rel`, tous deux dans le même partage.
/// La destination ne doit pas exister : aucun écrasement silencieux.
pub fn move_exact(root: &Path, src_rel: &str, dst_rel: &str) -> Result<(), FsError> {
    let src = item_path(root, src_rel)?;
    if clean_parts(dst_rel).map_err(FsError::from)?.is_empty() {
        return Err(FsError::Invalid);
    }
    let dst = resolve(root, dst_rel, false)?;
    // Un dossier ne peut pas être déplacé dans lui-même (ni dans l'un de ses sous-dossiers).
    if dst.starts_with(&src) && dst != src {
        return Err(FsError::Invalid);
    }
    if std::fs::symlink_metadata(&dst).is_ok() {
        // Windows ignore la casse : « a.txt » -> « A.txt » désigne le même fichier, c'est permis.
        let case_only = cfg!(windows) && src != dst && src.to_string_lossy().to_lowercase() == dst.to_string_lossy().to_lowercase();
        if !case_only {
            return Err(FsError::Conflict);
        }
    }
    if !dst.parent().is_some_and(Path::is_dir) {
        return Err(FsError::NotFound);
    }
    move_path(&src, &dst).map_err(|_| FsError::Io)
}

/// Déplace un fichier ou un dossier ; copie puis supprime si les deux emplacements sont
/// sur des disques différents (la corbeille est dans le dossier de données du programme).
pub fn move_path(src: &Path, dst: &Path) -> std::io::Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        // 17 = ERROR_NOT_SAME_DEVICE (Windows), 18 = EXDEV (Unix) : seuls cas où la copie est le bon repli.
        Err(e) if matches!(e.raw_os_error(), Some(17) | Some(18)) => {
            let copied = if src.is_dir() { copy_dir(src, dst) } else { std::fs::copy(src, dst).map(|_| ()) };
            if let Err(e) = copied {
                // Copie incomplète : on ne laisse pas de morceau à la destination.
                let _ = if dst.is_dir() { std::fs::remove_dir_all(dst) } else { std::fs::remove_file(dst) };
                return Err(e);
            }
            if src.is_dir() { std::fs::remove_dir_all(src) } else { std::fs::remove_file(src) }
        }
        Err(e) => Err(e),
    }
}

/// Copie récursive ; les liens symboliques sont ignorés (ils pourraient pointer hors du partage).
fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir(dst)?;
    for entry in std::fs::read_dir(src)?.flatten() {
        let meta = std::fs::symlink_metadata(entry.path())?;
        let to = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else if meta.is_file() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Arborescence de test propre à chaque test.
    pub fn tree(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("rusty_share_files_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("docs/sub")).unwrap();
        std::fs::create_dir_all(root.join("autre")).unwrap();
        std::fs::write(root.join("docs/a.txt"), b"a").unwrap();
        std::fs::write(root.join("autre/b.txt"), b"b").unwrap();
        root
    }

    #[test]
    fn file_moves_into_a_folder_and_back() {
        let root = tree("move");
        move_exact(&root, "docs/a.txt", "autre/a.txt").unwrap();
        assert!(!root.join("docs/a.txt").exists() && root.join("autre/a.txt").exists());
        move_exact(&root, "autre/a.txt", "docs/a.txt").unwrap();
        assert!(root.join("docs/a.txt").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn move_never_overwrites_nor_escapes() {
        let root = tree("guard");
        std::fs::write(root.join("docs/b.txt"), b"autre").unwrap();
        assert_eq!(move_exact(&root, "autre/b.txt", "docs/b.txt"), Err(FsError::Conflict));
        assert_eq!(std::fs::read(root.join("docs/b.txt")).unwrap(), b"autre");
        for bad in ["../x.txt", "docs/../../x.txt", "C:/x.txt", "docs\\..\\x.txt"] {
            assert_eq!(move_exact(&root, "docs/a.txt", bad), Err(FsError::Forbidden), "{bad}");
            assert_eq!(move_exact(&root, bad, "docs/z.txt"), Err(FsError::Forbidden), "{bad}");
        }
        assert!(root.join("docs/a.txt").exists());
        // La racine du partage ne se déplace pas ; la destination doit avoir un parent existant.
        assert_eq!(move_exact(&root, "", "x"), Err(FsError::Forbidden));
        assert_eq!(move_exact(&root, "docs/a.txt", "absent/a.txt"), Err(FsError::Forbidden));
        assert_eq!(move_exact(&root, "docs/inconnu.txt", "docs/x.txt"), Err(FsError::Forbidden));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn folder_cannot_move_into_itself() {
        let root = tree("self");
        assert_eq!(move_exact(&root, "docs", "docs/sub/docs"), Err(FsError::Invalid));
        assert!(root.join("docs/sub").is_dir());
        move_exact(&root, "docs", "autre/docs").unwrap();
        assert!(root.join("autre/docs/a.txt").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn names_stay_unique() {
        let root = tree("unique");
        assert_eq!(unique_name(&root.join("docs"), "a.txt"), "a (2).txt");
        std::fs::write(root.join("docs/a (2).txt"), b"").unwrap();
        assert_eq!(unique_name(&root.join("docs"), "a.txt"), "a (3).txt");
        assert_eq!(unique_name(&root.join("docs"), "neuf.txt"), "neuf.txt");
        assert_eq!(unique_name(&root.join("docs"), "sub"), "sub (2)");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn relative_path_helpers() {
        assert_eq!(join_rel("a/b", "c.txt"), "a/b/c.txt");
        assert_eq!(join_rel("", "c.txt"), "c.txt");
        assert_eq!(parent_rel("a/b/c.txt"), "a/b");
        assert_eq!(parent_rel("c.txt"), "");
        assert_eq!(file_name_of("a/b/c.txt").as_deref(), Some("c.txt"));
    }

    #[test]
    fn copy_fallback_copies_a_tree() {
        let root = tree("copy");
        copy_dir(&root.join("docs"), &root.join("copie")).unwrap();
        assert!(root.join("copie/a.txt").exists() && root.join("copie/sub").is_dir());
        let _ = std::fs::remove_dir_all(root);
    }
}
