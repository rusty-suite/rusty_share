//! Bibliothèque ISO, séparée des partages de documents : toutes les images disque de son
//! dossier racine (sous-dossiers compris), avec taille, date et empreinte SHA-256, et un
//! fichier `SHA256SUMS` pour vérifier les téléchargements. Pages et téléchargements sous
//! `/iso` ; aucun autre fichier du dossier n'est servi.
//!
//! Les empreintes sont calculées en arrière-plan (une image à la fois, fil séparé) et
//! gardées dans `<données>/iso-sums.toml`, avec la taille et la date de l'image : une image
//! n'est recalculée que si elle a changé. Base des futures fonctions réseau (démarrage PXE).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

/// Extensions reconnues comme images disque.
const EXTENSIONS: [&str; 2] = ["iso", "img"];
/// Profondeur maximale de recherche dans les sous-dossiers.
const MAX_DEPTH: usize = 8;
/// Nombre maximal d'images listées (garde-fou contre un disque immense).
const MAX_FILES: usize = 5000;

/// Une image trouvée dans la bibliothèque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsoFile {
    /// Chemin relatif au dossier racine, séparé par `/`.
    pub rel: String,
    pub path: PathBuf,
    pub size: u64,
    /// Date de modification (secondes Unix).
    pub modified: u64,
}

impl IsoFile {
    pub fn name(&self) -> &str {
        self.rel.rsplit('/').next().unwrap_or(&self.rel)
    }
    pub fn folder(&self) -> &str {
        self.rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
    }
}

/// Nom de fichier d'image disque (seuls ces fichiers sont servis par la bibliothèque).
pub fn is_image(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXTENSIONS.iter().any(|e| lower.ends_with(&format!(".{e}")))
}

/// Images du dossier racine et de ses sous-dossiers (liens symboliques et fichiers cachés
/// ignorés), triées par chemin.
pub fn scan(root: &Path) -> Vec<IsoFile> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(kind) = e.file_type() else { continue };
            if name.starts_with('.') || kind.is_symlink() {
                continue;
            }
            let child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((e.path(), child, depth + 1));
                }
            } else if is_image(&name) && out.len() < MAX_FILES {
                let meta = e.metadata().ok();
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let modified = meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
                out.push(IsoFile { rel: child, path: e.path(), size, modified });
            }
        }
    }
    out.sort_by_key(|f| f.rel.to_lowercase());
    out
}

/// Empreinte gardée : valable tant que la taille et la date n'ont pas changé.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sum {
    size: u64,
    modified: u64,
    sha256: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Cache {
    #[serde(default)]
    sums: BTreeMap<String, Sum>,
}

/// État d'une empreinte pour l'affichage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SumState {
    Ready(String),
    /// En file ou en cours de calcul.
    Pending,
}

/// Empreintes des images, calculées en arrière-plan.
pub struct Sums {
    file: PathBuf,
    cache: Mutex<Cache>,
    queue: Mutex<VecDeque<IsoFile>>,
    /// Un fil de calcul tourne déjà.
    working: Mutex<bool>,
}

impl Sums {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let file = data_dir.join("iso-sums.toml");
        let cache = std::fs::read_to_string(&file).ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default();
        Arc::new(Self { file, cache: Mutex::new(cache), queue: Mutex::new(VecDeque::new()), working: Mutex::new(false) })
    }

    fn key(f: &IsoFile) -> String {
        f.path.to_string_lossy().into_owned()
    }

    /// Empreinte d'une image ; si elle manque (ou si l'image a changé), elle est mise en file.
    pub fn get(self: &Arc<Self>, f: &IsoFile) -> SumState {
        let known = self.cache.lock().ok().and_then(|c| c.sums.get(&Self::key(f)).cloned());
        match known {
            Some(s) if s.size == f.size && s.modified == f.modified => SumState::Ready(s.sha256),
            _ => {
                self.enqueue(f.clone());
                SumState::Pending
            }
        }
    }

    fn enqueue(self: &Arc<Self>, f: IsoFile) {
        if let Ok(mut q) = self.queue.lock() {
            if !q.iter().any(|x| x.path == f.path) {
                q.push_back(f);
            }
        }
        let start = self.working.lock().map(|mut w| !std::mem::replace(&mut *w, true)).unwrap_or(false);
        if start {
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("iso-sums".into()).spawn(move || me.work());
            if spawned.is_err() {
                if let Ok(mut w) = self.working.lock() {
                    *w = false;
                }
            }
        }
    }

    /// Fil de calcul : vide la file, une image à la fois, puis s'arrête.
    fn work(self: Arc<Self>) {
        loop {
            let next = self.queue.lock().ok().and_then(|mut q| q.pop_front());
            let Some(f) = next else { break };
            match sha256_file(&f.path) {
                Ok(sha256) => {
                    if let Ok(mut c) = self.cache.lock() {
                        c.sums.insert(Self::key(&f), Sum { size: f.size, modified: f.modified, sha256 });
                        // Images disparues : leur empreinte ne sert plus.
                        c.sums.retain(|k, _| Path::new(k).exists());
                        if let Ok(text) = toml::to_string(&*c) {
                            if let Err(e) = crate::safe_io::write_atomic(&self.file, text.as_bytes()) {
                                log::warn!("Empreintes ISO non enregistrées : {e}");
                            }
                        }
                    }
                }
                Err(e) => log::warn!("Empreinte impossible pour {} : {e}", f.rel),
            }
        }
        if let Ok(mut w) = self.working.lock() {
            *w = false;
        }
        // Une image ajoutée pendant l'arrêt du fil : on repart.
        let left = self.queue.lock().map(|q| !q.is_empty()).unwrap_or(false);
        if left {
            if let Some(f) = self.queue.lock().ok().and_then(|mut q| q.pop_front()) {
                self.enqueue(f);
            }
        }
    }

    /// Contenu d'un fichier `SHA256SUMS` (format de `sha256sum`) des images déjà calculées.
    pub fn sums_file(self: &Arc<Self>, files: &[IsoFile]) -> String {
        let mut out = String::new();
        for f in files {
            if let SumState::Ready(h) = self.get(f) {
                out.push_str(&format!("{h}  {}\n", f.rel));
            }
        }
        out
    }
}

/// SHA-256 d'un fichier, lu par blocs (mémoire constante, images de plusieurs Go).
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_is_scanned_and_summed_in_background() {
        let dir = std::env::temp_dir().join(format!("rs_iso_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lib/Linux/Ubuntu")).unwrap();
        std::fs::create_dir_all(dir.join("lib/.cache")).unwrap();
        std::fs::write(dir.join("lib/Linux/Ubuntu/ubuntu.iso"), b"abc").unwrap();
        std::fs::write(dir.join("lib/Outils.IMG"), b"").unwrap();
        std::fs::write(dir.join("lib/lisezmoi.txt"), b"x").unwrap();
        std::fs::write(dir.join("lib/.cache/cache.iso"), b"x").unwrap();
        let files = scan(&dir.join("lib"));
        assert_eq!(files.iter().map(|f| f.rel.as_str()).collect::<Vec<_>>(), ["Linux/Ubuntu/ubuntu.iso", "Outils.IMG"]);
        assert_eq!((files[0].name(), files[0].folder(), files[0].size), ("ubuntu.iso", "Linux/Ubuntu", 3));
        let sums = Sums::new(&dir);
        assert_eq!(sums.get(&files[0]), SumState::Pending);
        // Calcul en arrière-plan, puis empreinte connue (SHA-256 de « abc »).
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut ready = false;
        for _ in 0..200 {
            if sums.get(&files[0]) == SumState::Ready(abc.into()) {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready);
        // Relue depuis le cache (nouvelle instance) ; le fichier SHA256SUMS la contient.
        let again = Sums::new(&dir);
        assert_eq!(again.get(&files[0]), SumState::Ready(abc.into()));
        assert!(again.sums_file(&files[..1]).contains(&format!("{abc}  Linux/Ubuntu/ubuntu.iso\n")));
        // Image modifiée (taille différente) : recalculée.
        std::fs::write(dir.join("lib/Linux/Ubuntu/ubuntu.iso"), b"abcd").unwrap();
        let changed = scan(&dir.join("lib"));
        assert_eq!(again.get(&changed[0]), SumState::Pending);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
