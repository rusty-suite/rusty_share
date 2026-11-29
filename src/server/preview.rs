//! Aperçu des formats courants : types de contenu autorisés, rendu Markdown assaini,
//! plages d'octets (lecture audio / vidéo avec avance rapide).
//!
//! Principe de sécurité : seuls les types listés ici sont servis « en ligne », avec un
//! type de contenu fixé par le serveur (jamais déduit du fichier). HTML, SVG et tout ce
//! qui peut contenir du script sont affichés comme TEXTE échappé, jamais interprétés.

use std::collections::HashSet;

/// Taille maximale d'un texte affiché dans la page (le reste est tronqué).
pub const TEXT_MAX: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Image,
    Pdf,
    Audio,
    Video,
    /// Texte brut (y compris le code source, HTML et SVG montrés comme texte).
    Text,
    Markdown,
}

fn extension(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Type de contenu imposé pour la route d'aperçu brut (`None` = pas d'aperçu).
pub fn content_type(name: &str) -> Option<&'static str> {
    Some(match extension(name).as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "m4a" => "audio/mp4",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "mov" => "video/quicktime",
        // Tout le reste prévisualisable est du texte : toujours text/plain, jamais text/html.
        e if is_text_ext(e) || e == "md" || e == "markdown" => "text/plain; charset=utf-8",
        _ => return None,
    })
}

fn is_text_ext(e: &str) -> bool {
    matches!(
        e,
        "txt" | "log" | "csv" | "tsv" | "json" | "xml" | "yml" | "yaml" | "ini" | "toml" | "cfg" | "conf" | "html" | "htm" | "css" | "js" | "ts" | "rs" | "py"
            | "sh" | "bat" | "ps1" | "c" | "h" | "cpp" | "hpp" | "java" | "go" | "sql" | "svg" | "tex" | "srt" | "nfo"
    )
}

pub fn kind_of(name: &str) -> Option<Kind> {
    let e = extension(name);
    match content_type(name)? {
        t if t.starts_with("image/") => Some(Kind::Image),
        "application/pdf" => Some(Kind::Pdf),
        t if t.starts_with("audio/") => Some(Kind::Audio),
        t if t.starts_with("video/") => Some(Kind::Video),
        _ if e == "md" || e == "markdown" => Some(Kind::Markdown),
        _ => Some(Kind::Text),
    }
}

/// Les contenus qui peuvent être rendus dans un cadre : le navigateur ne les exécute pas.
/// Le PDF est le seul servi sans `sandbox` (le lecteur PDF du navigateur est bloqué dans un
/// cadre isolé) ; son type fixé et `nosniff` empêchent qu'il soit pris pour du HTML.
pub fn needs_sandbox(name: &str) -> bool {
    content_type(name) != Some("application/pdf")
}

/// Fichier binaire déguisé en texte : on ne l'affiche pas.
pub fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|&b| b == 0)
}

/// Markdown -> HTML assaini. Deux étapes : rendu (le HTML brut du document est conservé
/// par le rendu), puis assainissement par liste blanche : plus de script, de gestionnaire
/// d'événement, de `javascript:`, ni d'adresse relative (elle pointerait hors du partage).
pub fn render_markdown(src: &str) -> String {
    use pulldown_cmark::{html, Options, Parser};
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut raw = String::new();
    html::push_html(&mut raw, Parser::new_ext(src, opts));
    let schemes: HashSet<&str> = ["http", "https", "mailto"].into_iter().collect();
    let mut cleaner = ammonia::Builder::default();
    cleaner.url_schemes(schemes).url_relative(ammonia::UrlRelative::Deny).link_rel(Some("noopener noreferrer nofollow"));
    cleaner.clean(&raw).to_string()
}

/// Plage demandée par un en-tête `Range`.
#[derive(Debug, PartialEq, Eq)]
pub enum RangeReq {
    /// Pas de plage (ou plage multiple, non gérée) : tout le fichier.
    Full,
    /// Octets `start..=end`.
    Partial(u64, u64),
    Unsatisfiable,
}

pub fn parse_range(header: Option<&str>, len: u64) -> RangeReq {
    let Some(spec) = header.and_then(|h| h.trim().strip_prefix("bytes=")) else { return RangeReq::Full };
    if spec.contains(',') {
        return RangeReq::Full;
    }
    let Some((a, b)) = spec.split_once('-') else { return RangeReq::Full };
    let (a, b) = (a.trim(), b.trim());
    let range = if a.is_empty() {
        // « -N » : les N derniers octets.
        b.parse::<u64>().ok().filter(|n| *n > 0).map(|n| (len.saturating_sub(n), len.saturating_sub(1)))
    } else {
        a.parse::<u64>().ok().map(|s| (s, b.parse::<u64>().ok().map(|e| e.min(len.saturating_sub(1))).unwrap_or(len.saturating_sub(1))))
    };
    match range {
        Some((s, e)) if len > 0 && s <= e && s < len => RangeReq::Partial(s, e),
        Some(_) => RangeReq::Unsatisfiable,
        None => RangeReq::Full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_safe_types_are_previewed() {
        assert_eq!(content_type("photo.JPG"), Some("image/jpeg"));
        assert_eq!(content_type("doc.pdf"), Some("application/pdf"));
        // HTML et SVG ne sont jamais servis comme tels : texte brut seulement.
        assert_eq!(content_type("page.html"), Some("text/plain; charset=utf-8"));
        assert_eq!(content_type("image.svg"), Some("text/plain; charset=utf-8"));
        assert_eq!(content_type("setup.exe"), None);
        assert_eq!(content_type("sans_extension"), None);
        assert_eq!(kind_of("a.mp4"), Some(Kind::Video));
        assert_eq!(kind_of("a.flac"), Some(Kind::Audio));
        assert_eq!(kind_of("README.md"), Some(Kind::Markdown));
        assert_eq!(kind_of("a.html"), Some(Kind::Text));
        assert_eq!(kind_of("a.zip"), None);
        assert!(needs_sandbox("a.png") && !needs_sandbox("a.pdf"));
    }

    #[test]
    fn markdown_is_rendered_and_sanitized() {
        let html = render_markdown("# Titre\n\n**gras** et [lien](https://exemple.org)\n\n| a | b |\n|---|---|\n| 1 | 2 |");
        assert!(html.contains("<h1>Titre</h1>") && html.contains("<strong>gras</strong>") && html.contains("<table>"));
        assert!(html.contains("rel=\"noopener noreferrer nofollow\""));
        let evil = render_markdown(
            "<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>\n\n[clic](javascript:alert(1))\n\n<iframe src=\"https://x\"></iframe>\n\n[rel](../secret.txt)\n\n<a href=\"data:text/html,<script>1</script>\" onclick=\"x()\">d</a>",
        );
        for bad in ["<script", "onerror", "onclick", "javascript:", "<iframe", "data:", "../secret"] {
            assert!(!evil.contains(bad), "{bad} présent dans {evil}");
        }
    }

    #[test]
    fn ranges_are_parsed() {
        assert_eq!(parse_range(None, 100), RangeReq::Full);
        assert_eq!(parse_range(Some("bytes=0-9"), 100), RangeReq::Partial(0, 9));
        assert_eq!(parse_range(Some("bytes=90-"), 100), RangeReq::Partial(90, 99));
        assert_eq!(parse_range(Some("bytes=-10"), 100), RangeReq::Partial(90, 99));
        assert_eq!(parse_range(Some("bytes=50-500"), 100), RangeReq::Partial(50, 99));
        assert_eq!(parse_range(Some("bytes=100-"), 100), RangeReq::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=9-5"), 100), RangeReq::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 100), RangeReq::Full);
        assert_eq!(parse_range(Some("bytes=0-0"), 0), RangeReq::Unsatisfiable);
        assert_eq!(parse_range(Some("octets=1-2"), 100), RangeReq::Full);
    }

    #[test]
    fn binary_content_is_detected() {
        assert!(looks_binary(b"MZ\0\0"));
        assert!(!looks_binary("texte accentué".as_bytes()));
    }
}
