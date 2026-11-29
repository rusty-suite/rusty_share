//! Archive zip d'un dossier, envoyée en flux (mémoire constante, quelle que soit la taille).
//!
//! L'inventaire est fait AVANT d'envoyer le premier octet : si le dossier dépasse la limite
//! de taille ou de nombre d'éléments, la réponse est un refus clair (413) et non une archive
//! tronquée. Les liens symboliques sont ignorés : ils pourraient pointer hors du partage.
//! Les fichiers sont stockés sans compression (réseau local : le processeur compte plus que
//! la bande passante, et photos / vidéos sont déjà compressées).

use axum::body::Body;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum ZipError {
    TooLarge,
    TooMany,
    Io,
}

pub struct Entry {
    path: PathBuf,
    /// Nom dans l'archive (séparateur `/`).
    name: String,
    dir: bool,
    size: u64,
}

/// Inventaire d'un dossier avec ses limites. `top` est le dossier racine de l'archive.
pub fn collect(root: &Path, top: &str, max_bytes: Option<u64>, max_entries: Option<usize>) -> Result<Vec<Entry>, ZipError> {
    let mut out = vec![Entry { path: root.to_path_buf(), name: format!("{top}/"), dir: true, size: 0 }];
    let (mut total, mut stack) = (0u64, vec![(root.to_path_buf(), top.to_string())]);
    while let Some((dir, prefix)) = stack.pop() {
        for e in std::fs::read_dir(&dir).map_err(|_| ZipError::Io)?.flatten() {
            let meta = std::fs::symlink_metadata(e.path()).map_err(|_| ZipError::Io)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = format!("{prefix}/{}", e.file_name().to_string_lossy());
            if meta.is_dir() {
                out.push(Entry { path: e.path(), name: format!("{name}/"), dir: true, size: 0 });
                stack.push((e.path(), name));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
                out.push(Entry { path: e.path(), name, dir: false, size: meta.len() });
            }
            if max_entries.is_some_and(|m| out.len() > m) {
                return Err(ZipError::TooMany);
            }
            if max_bytes.is_some_and(|m| total > m) {
                return Err(ZipError::TooLarge);
            }
        }
    }
    Ok(out)
}

/// Écrivain qui envoie les octets par morceaux dans un canal (côté fil de compression).
struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<std::io::Result<axum::body::Bytes>>,
    buf: Vec<u8>,
}

const CHUNK: usize = 64 * 1024;

impl ChannelWriter {
    fn send_buf(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = axum::body::Bytes::from(std::mem::take(&mut self.buf));
        // Le client a coupé la connexion : on arrête la compression.
        self.tx.blocking_send(Ok(chunk)).map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= CHUNK {
            self.send_buf()?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.send_buf()
    }
}

/// Écrit l'archive dans `out` (séparé du réseau pour pouvoir être testé).
pub fn write_zip<W: Write>(entries: &[Entry], out: W) -> std::io::Result<()> {
    use zip::write::SimpleFileOptions;
    let mut zip = zip::ZipWriter::new_stream(out);
    for e in entries {
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored).large_file(e.size >= u64::from(u32::MAX));
        if e.dir {
            zip.add_directory(&e.name, opts).map_err(std::io::Error::other)?;
        } else {
            zip.start_file(&e.name, opts).map_err(std::io::Error::other)?;
            std::io::copy(&mut std::fs::File::open(&e.path)?, &mut zip)?;
        }
    }
    zip.finish().map_err(std::io::Error::other)?.flush()
}

/// Corps de réponse en flux pour l'inventaire donné.
pub fn stream(entries: Vec<Entry>) -> Body {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let err_tx = tx.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = write_zip(&entries, ChannelWriter { tx, buf: Vec::new() }) {
            // Erreur en cours de route : la réponse est coupée (le client voit un échec).
            let _ = err_tx.blocking_send(Err(e));
        }
    });
    Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
}

#[cfg(test)]
mod tests {
    use super::super::files::tests::tree;
    use super::*;
    use std::io::Read;

    #[test]
    fn folder_is_zipped_with_its_tree() {
        let root = tree("zip");
        std::fs::write(root.join("docs/sub/c.txt"), b"contenu c").unwrap();
        let entries = collect(&root.join("docs"), "docs", None, None).unwrap();
        let mut bytes = Vec::new();
        write_zip(&entries, &mut bytes).unwrap();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        let names: Vec<String> = (0..archive.len()).map(|i| archive.by_index(i).unwrap().name().unwrap().into_owned()).collect();
        for n in ["docs/", "docs/a.txt", "docs/sub/", "docs/sub/c.txt"] {
            assert!(names.contains(&n.to_string()), "{n} absent de {names:?}");
        }
        let mut s = String::new();
        archive.by_name("docs/sub/c.txt").unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "contenu c");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn limits_refuse_before_streaming() {
        let root = tree("ziplimit");
        std::fs::write(root.join("docs/gros.bin"), vec![0u8; 5000]).unwrap();
        assert_eq!(collect(&root.join("docs"), "docs", Some(1000), None).err(), Some(ZipError::TooLarge));
        assert_eq!(collect(&root.join("docs"), "docs", None, Some(2)).err(), Some(ZipError::TooMany));
        assert!(collect(&root.join("docs"), "docs", Some(1_000_000), Some(100)).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }
}
