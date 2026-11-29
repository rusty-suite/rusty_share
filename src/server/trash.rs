//! Corbeille interne : un élément supprimé depuis la vue web n'est pas détruit, il est
//! déplacé dans `<données>/trash/<id>/` avec ses métadonnées, puis purgé après N jours.
//!
//! Disposition : `trash/<id>/meta.json` et `trash/<id>/data` (l'élément lui-même).
//! `<id>` = `<secondes unix>-<16 hexa aléatoires>` ; il vient parfois d'une adresse web :
//! il est donc validé strictement avant d'être transformé en chemin.

use super::files::{self, FsError};
use crate::paths::clean_parts;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const SECS_PER_DAY: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub share: String,
    /// Chemin d'origine dans le partage (séparateur `/`).
    pub rel: String,
    pub name: String,
    pub user: String,
    /// Secondes depuis l'époque Unix.
    pub deleted_at: u64,
    pub is_dir: bool,
}

pub struct Trash {
    dir: PathBuf,
}

/// Identifiant bien formé (rien qui puisse sortir du dossier de la corbeille).
pub fn valid_id(id: &str) -> bool {
    match id.split_once('-') {
        Some((secs, rand)) => {
            !secs.is_empty()
                && secs.len() <= 12
                && secs.bytes().all(|b| b.is_ascii_digit())
                && rand.len() == 16
                && rand.bytes().all(|b| b.is_ascii_hexdigit())
        }
        None => false,
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Trash {
    pub fn new(data_dir: &Path) -> Self {
        Self { dir: data_dir.join("trash") }
    }

    fn item_dir(&self, id: &str) -> Option<PathBuf> {
        valid_id(id).then(|| self.dir.join(id))
    }

    /// Met `item` à la corbeille ; renvoie l'identifiant (pour l'annulation).
    pub fn put(&self, meta: Meta, item: &Path) -> Result<String, FsError> {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).map_err(|_| FsError::Io)?;
        let id = format!("{}-{}", meta.deleted_at, hex::encode(rnd));
        let dir = self.dir.join(&id);
        std::fs::create_dir_all(&dir).map_err(|_| FsError::Io)?;
        let json = serde_json::to_string(&meta).map_err(|_| FsError::Io)?;
        let moved = std::fs::write(dir.join("meta.json"), json).and_then(|_| files::move_path(item, &dir.join("data")));
        if moved.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(FsError::Io);
        }
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<Meta> {
        let text = std::fs::read_to_string(self.item_dir(id)?.join("meta.json")).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Éléments supprimés d'un partage, les plus récents d'abord.
    pub fn list(&self, share: &str) -> Vec<(String, Meta)> {
        let mut out: Vec<(String, Meta)> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let id = e.file_name().to_string_lossy().into_owned();
                self.get(&id).filter(|m| m.share == share).map(|m| (id, m))
            })
            .collect();
        out.sort_by(|a, b| b.1.deleted_at.cmp(&a.1.deleted_at));
        out
    }

    /// Remet un élément à sa place d'origine dans `root`. Si le nom est pris, un nom libre
    /// est choisi ; si le dossier d'origine a disparu, l'élément revient à la racine du
    /// partage : rien n'est perdu. Renvoie le nouveau chemin relatif.
    pub fn restore(&self, id: &str, root: &Path) -> Result<String, FsError> {
        let dir = self.item_dir(id).ok_or(FsError::Forbidden)?;
        let meta = self.get(id).ok_or(FsError::NotFound)?;
        let parent_rel = files::parent_rel(&meta.rel);
        let (parent_rel, parent) = match files::dir_path(root, &parent_rel) {
            Ok(p) => (parent_rel, p),
            Err(_) => (String::new(), files::dir_path(root, "")?),
        };
        // Le nom vient du fichier de métadonnées : même vérification qu'une adresse.
        let name = clean_parts(&meta.name).ok().filter(|p| p.len() == 1).map(|p| p[0].clone()).ok_or(FsError::Forbidden)?;
        let name = files::unique_name(&parent, &name);
        files::move_path(&dir.join("data"), &parent.join(&name)).map_err(|_| FsError::Io)?;
        let _ = std::fs::remove_dir_all(dir);
        Ok(files::join_rel(&parent_rel, &name))
    }

    /// Supprime pour de bon les éléments plus vieux que `days` jours (0 = jamais).
    pub fn purge(&self, days: u32, now: u64) -> usize {
        if days == 0 {
            return 0;
        }
        let limit = u64::from(days) * SECS_PER_DAY;
        let mut removed = 0;
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let id = entry.file_name().to_string_lossy().into_owned();
            if !valid_id(&id) {
                continue;
            }
            let Some(secs) = id.split('-').next().and_then(|s| s.parse::<u64>().ok()) else { continue };
            if now.saturating_sub(secs) > limit && std::fs::remove_dir_all(entry.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::super::files::tests::tree;
    use super::*;

    fn meta(rel: &str, at: u64) -> Meta {
        Meta { share: "docs".into(), rel: rel.into(), name: files::file_name_of(rel).unwrap(), user: "anna".into(), deleted_at: at, is_dir: false }
    }

    fn data_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rusty_share_trashdata_{tag}_{}", std::process::id()))
    }

    #[test]
    fn ids_are_validated() {
        assert!(valid_id("1700000000-0123456789abcdef"));
        for bad in ["", "../x", "1-2", "1700000000-0123456789abcde", "x-0123456789abcdef", "1700000000-0123456789abcdeg", "1/2-0123456789abcdef"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn deleted_item_goes_to_trash_and_comes_back() {
        let root = tree("trash");
        let data = data_dir("a");
        let trash = Trash::new(&data);
        let id = trash.put(meta("docs/a.txt", 1000), &root.join("docs/a.txt")).unwrap();
        assert!(!root.join("docs/a.txt").exists());
        assert_eq!(trash.list("docs").len(), 1);
        assert!(trash.list("autre-partage").is_empty());
        assert_eq!(trash.restore(&id, &root).unwrap(), "docs/a.txt");
        assert_eq!(std::fs::read(root.join("docs/a.txt")).unwrap(), b"a");
        assert!(trash.list("docs").is_empty());
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn restore_never_overwrites_and_survives_a_missing_folder() {
        let root = tree("restore");
        let data = data_dir("b");
        let trash = Trash::new(&data);
        let id = trash.put(meta("docs/a.txt", 1000), &root.join("docs/a.txt")).unwrap();
        std::fs::write(root.join("docs/a.txt"), b"nouveau").unwrap();
        assert_eq!(trash.restore(&id, &root).unwrap(), "docs/a (2).txt");
        assert_eq!(std::fs::read(root.join("docs/a.txt")).unwrap(), b"nouveau");
        // Dossier d'origine supprimé : retour à la racine du partage.
        std::fs::write(root.join("docs/sub/z.txt"), b"z").unwrap();
        let id = trash.put(meta("docs/sub/z.txt", 1001), &root.join("docs/sub/z.txt")).unwrap();
        std::fs::remove_dir_all(root.join("docs/sub")).unwrap();
        assert_eq!(trash.restore(&id, &root).unwrap(), "z.txt");
        assert!(root.join("z.txt").exists());
        assert_eq!(trash.restore("../etc", &root), Err(FsError::Forbidden));
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn old_items_are_purged() {
        let root = tree("purge");
        let data = data_dir("c");
        let trash = Trash::new(&data);
        let day = SECS_PER_DAY;
        let old = trash.put(meta("docs/a.txt", 1000), &root.join("docs/a.txt")).unwrap();
        let recent = trash.put(meta("autre/b.txt", 1000 + 40 * day), &root.join("autre/b.txt")).unwrap();
        assert_eq!(trash.purge(0, 1000 + 100 * day), 0, "0 jour = jamais de purge");
        assert_eq!(trash.purge(30, 1000 + 41 * day), 1);
        assert!(trash.get(&old).is_none() && trash.get(&recent).is_some());
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(data);
    }
}
