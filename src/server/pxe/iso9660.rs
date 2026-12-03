//! Lecture minimale d'une image ISO 9660 : trouver un fichier par son chemin et savoir où il
//! se trouve dans l'image (position, taille). Les fichiers d'une ISO sont d'un seul bloc :
//! le démarrage réseau sert directement cette portion de l'image (noyau, initrd…), sans rien
//! extraire sur le disque.
//!
//! Noms : Rock Ridge (`NM`, noms Linux complets), sinon Joliet (UCS-2, images Windows), sinon
//! noms ISO 9660 de base (`VMLINUZ.;1`). La recherche ignore la casse.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR: u64 = 2048;
/// Garde-fous : profondeur de chemin et taille d'un répertoire lu.
const MAX_DEPTH: usize = 16;
const MAX_DIR_BYTES: u32 = 4 * 1024 * 1024;

/// Un fichier dans l'image : position (octets depuis le début de l'image) et taille.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub offset: u64,
    pub len: u64,
}

struct Record {
    lba: u32,
    len: u32,
    dir: bool,
    name: String,
}

/// Image ouverte : racine du système de noms le plus riche disponible.
pub struct Iso {
    file: File,
    root: (u32, u32),
    joliet: bool,
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl Iso {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut file = File::open(path)?;
        let mut pvd_root = None;
        let mut joliet_root = None;
        let mut sector = vec![0u8; SECTOR as usize];
        for i in 16..64u64 {
            file.seek(SeekFrom::Start(i * SECTOR))?;
            if file.read_exact(&mut sector).is_err() || &sector[1..6] != b"CD001" {
                break;
            }
            let root = (le32(&sector[156 + 2..]), le32(&sector[156 + 10..]));
            match sector[0] {
                1 => pvd_root = Some(root),
                // Volume supplémentaire Joliet : séquences d'échappement UCS-2 niveaux 1 à 3.
                2 if sector[88] == 0x25 && sector[89] == 0x2F && matches!(sector[90], 0x40 | 0x43 | 0x45) => joliet_root = Some(root),
                255 => break,
                _ => {}
            }
        }
        let pvd = pvd_root.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "pas une image ISO 9660"))?;
        let mut iso = Self { file, root: pvd, joliet: false };
        // Rock Ridge présent (noms Linux) : on garde le volume principal ; sinon Joliet s'il existe.
        if !iso.has_rock_ridge() {
            if let Some(j) = joliet_root {
                iso.root = j;
                iso.joliet = true;
            }
        }
        Ok(iso)
    }

    fn has_rock_ridge(&mut self) -> bool {
        let (lba, len) = self.root;
        self.read_dir(lba, len).map(|entries| entries.iter().any(|r| r.name.chars().any(|c| c.is_lowercase()))).unwrap_or(false)
    }

    fn read_dir(&mut self, lba: u32, len: u32) -> std::io::Result<Vec<Record>> {
        let len = len.min(MAX_DIR_BYTES);
        let mut buf = vec![0u8; len as usize];
        self.file.seek(SeekFrom::Start(u64::from(lba) * SECTOR))?;
        self.file.read_exact(&mut buf)?;
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            let rec_len = buf[pos] as usize;
            if rec_len == 0 {
                // Fin des enregistrements de ce secteur : on passe au suivant.
                pos = (pos / SECTOR as usize + 1) * SECTOR as usize;
                continue;
            }
            if pos + rec_len > buf.len() || rec_len < 34 {
                break;
            }
            let r = &buf[pos..pos + rec_len];
            let name_len = r[32] as usize;
            if 33 + name_len > r.len() {
                break;
            }
            let raw = &r[33..33 + name_len];
            // « . » et « .. » (noms 0x00 et 0x01) : ignorés.
            if !(name_len == 1 && raw[0] <= 1) {
                let su_start = 33 + name_len + usize::from(name_len % 2 == 0);
                let name = if self.joliet {
                    let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                    clean(&String::from_utf16_lossy(&units))
                } else {
                    rock_ridge_name(r.get(su_start..).unwrap_or(&[])).unwrap_or_else(|| clean(&String::from_utf8_lossy(raw)))
                };
                out.push(Record { lba: le32(&r[2..]), len: le32(&r[10..]), dir: r[25] & 2 != 0, name });
            }
            pos += rec_len;
        }
        Ok(out)
    }

    /// Position d'un fichier de l'image (`casper/vmlinuz`), casse ignorée.
    pub fn find(&mut self, path: &str) -> Option<Extent> {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() || parts.len() > MAX_DEPTH {
            return None;
        }
        let (mut lba, mut len) = self.root;
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let rec = self.read_dir(lba, len).ok()?.into_iter().find(|r| r.name.eq_ignore_ascii_case(part) && r.dir != last)?;
            if last {
                return Some(Extent { offset: u64::from(rec.lba) * SECTOR, len: u64::from(rec.len) });
            }
            (lba, len) = (rec.lba, rec.len);
        }
        None
    }

    /// Noms des fichiers d'un dossier de l'image (vide s'il n'existe pas).
    pub fn list(&mut self, dir: &str) -> Vec<String> {
        let mut at = self.root;
        for part in dir.split('/').filter(|p| !p.is_empty()) {
            let Some(rec) = self.read_dir(at.0, at.1).ok().and_then(|v| v.into_iter().find(|r| r.dir && r.name.eq_ignore_ascii_case(part))) else { return Vec::new() };
            at = (rec.lba, rec.len);
        }
        self.read_dir(at.0, at.1).map(|v| v.into_iter().filter(|r| !r.dir).map(|r| r.name).collect()).unwrap_or_default()
    }

    /// Le premier des chemins proposés qui existe dans l'image.
    pub fn first(&mut self, candidates: &[&str]) -> Option<(String, Extent)> {
        candidates.iter().find_map(|c| self.find(c).map(|e| (c.to_string(), e)))
    }
}

/// Nom ISO de base sans version (`;1`) ni point final.
fn clean(name: &str) -> String {
    let n = name.split(';').next().unwrap_or(name);
    n.strip_suffix('.').unwrap_or(n).to_string()
}

/// Nom Rock Ridge (entrées `NM` de la zone système), s'il y en a.
fn rock_ridge_name(su: &[u8]) -> Option<String> {
    let mut name = Vec::new();
    let mut pos = 0;
    while pos + 4 <= su.len() {
        let (sig, len) = (&su[pos..pos + 2], su[pos + 2] as usize);
        if len < 4 || pos + len > su.len() {
            break;
        }
        if sig == b"NM" && len >= 5 {
            name.extend_from_slice(&su[pos + 5..pos + len]);
        }
        pos += len;
    }
    (!name.is_empty()).then(|| String::from_utf8_lossy(&name).into_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Enregistrement de répertoire (avec un nom Rock Ridge facultatif).
    fn record(lba: u32, len: u32, dir: bool, name: &[u8], rr: Option<&str>) -> Vec<u8> {
        let mut su = Vec::new();
        if let Some(n) = rr {
            su.extend_from_slice(b"NM");
            su.push(5 + n.len() as u8);
            su.extend_from_slice(&[1, 0]);
            su.extend_from_slice(n.as_bytes());
        }
        let pad = usize::from(name.len() % 2 == 0);
        let total = 33 + name.len() + pad + su.len();
        let mut r = vec![0u8; total];
        r[0] = total as u8;
        r[2..6].copy_from_slice(&lba.to_le_bytes());
        r[6..10].copy_from_slice(&lba.to_be_bytes());
        r[10..14].copy_from_slice(&len.to_le_bytes());
        r[14..18].copy_from_slice(&len.to_be_bytes());
        r[25] = if dir { 2 } else { 0 };
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r[33 + name.len() + pad..].copy_from_slice(&su);
        r
    }

    /// Petite image : `casper/vmlinuz` (« KERNEL ») et `casper/initrd` (« INITRD! »), noms Rock Ridge.
    pub(crate) fn sample_iso() -> Vec<u8> {
        let mut img = vec![0u8; 24 * SECTOR as usize];
        let s = |n: usize| n * SECTOR as usize;
        // Volume principal (secteur 16), terminateur (17).
        img[s(16)] = 1;
        img[s(16) + 1..s(16) + 6].copy_from_slice(b"CD001");
        let root = record(18, SECTOR as u32, true, &[0], None);
        img[s(16) + 156..s(16) + 156 + root.len()].copy_from_slice(&root);
        img[s(17)] = 255;
        img[s(17) + 1..s(17) + 6].copy_from_slice(b"CD001");
        // Racine (18) : « . », « .. », CASPER → 19.
        let mut dir = Vec::new();
        dir.extend(record(18, SECTOR as u32, true, &[0], None));
        dir.extend(record(18, SECTOR as u32, true, &[1], None));
        dir.extend(record(19, SECTOR as u32, true, b"CASPER", Some("casper")));
        img[s(18)..s(18) + dir.len()].copy_from_slice(&dir);
        // casper (19) : VMLINUZ.;1 → 20, INITRD.;1 → 21.
        let mut dir = Vec::new();
        dir.extend(record(19, SECTOR as u32, true, &[0], None));
        dir.extend(record(18, SECTOR as u32, true, &[1], None));
        dir.extend(record(20, 6, false, b"VMLINUZ.;1", Some("vmlinuz")));
        dir.extend(record(21, 7, false, b"INITRD.;1", Some("initrd")));
        img[s(19)..s(19) + dir.len()].copy_from_slice(&dir);
        img[s(20)..s(20) + 6].copy_from_slice(b"KERNEL");
        img[s(21)..s(21) + 7].copy_from_slice(b"INITRD!");
        img
    }

    #[test]
    fn files_are_found_by_their_linux_name() {
        let path = std::env::temp_dir().join(format!("rs_iso9660_{}.iso", std::process::id()));
        std::fs::write(&path, sample_iso()).unwrap();
        let mut iso = Iso::open(&path).unwrap();
        let k = iso.find("casper/vmlinuz").unwrap();
        assert_eq!(k, Extent { offset: 20 * SECTOR, len: 6 });
        assert_eq!(iso.find("CASPER/VMLINUZ"), Some(k), "casse ignorée");
        assert!(iso.find("casper").is_none(), "un dossier n'est pas un fichier");
        assert!(iso.find("casper/absent").is_none() && iso.find("").is_none());
        assert_eq!(iso.first(&["live/vmlinuz", "casper/initrd"]).map(|(p, e)| (p, e.len)), Some(("casper/initrd".to_string(), 7)));
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[k.offset as usize..(k.offset + k.len) as usize], b"KERNEL");
        assert_eq!(iso.list("casper"), ["vmlinuz", "initrd"]);
        assert!(iso.list("absent").is_empty());
        assert!(Iso::open(Path::new("Cargo.toml")).is_err(), "pas une ISO");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn base_names_lose_their_version() {
        assert_eq!(clean("VMLINUZ.;1"), "VMLINUZ");
        assert_eq!(clean("INITRD.LZ;1"), "INITRD.LZ");
        assert_eq!(rock_ridge_name(b"NM\x0a\x01\x00hello"), Some("hello".into()));
        assert_eq!(rock_ridge_name(b"PX\x04\x01"), None);
    }
}
