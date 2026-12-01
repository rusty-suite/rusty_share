//! Assistant client du relais de licences, ouvert par le lien `rusty-share://mount?…` de la
//! page web (bouton « Monter sur ma machine »).
//!
//! Il ouvre sur cet ordinateur un port local (`127.0.0.1`, ou `127.0.0.2` si un logiciel
//! de licence local occupe déjà le port) relié au serveur de licences du fabricant à
//! travers le tunnel de Rusty Share. Le logiciel sous licence est réglé pour chercher son
//! serveur à cette adresse. Une petite fenêtre montre l'état (poste attribué, place dans
//! la file) ; « Libérer » ou la fermeture de la fenêtre rend le poste aux autres.
//!
//! Sécurité : le certificat du serveur (auto-signé) est vérifié par son empreinte,
//! transmise dans le lien ; le jeton du lien n'ouvre que cette licence et n'est jamais
//! écrit dans le journal.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Paramètres lus dans le lien.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub scheme_https: bool,
    pub host: String,
    pub port: u16,
    pub license: String,
    pub token: String,
    pub local_port: u16,
    pub fingerprint: Option<String>,
}

/// Lit `rusty-share://mount?server=…&license=…&token=…&port=…&fp=…`.
pub fn parse_link(link: &str) -> Option<Link> {
    let query = link.strip_prefix("rusty-share://mount?").or_else(|| link.strip_prefix("rusty-share://mount/?"))?;
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        let v = percent_encoding::percent_decode_str(v).decode_utf8().ok()?.to_string();
        map.insert(k.to_string(), v);
    }
    let server = map.get("server")?;
    let (https, rest) = if let Some(r) = server.strip_prefix("https://") {
        (true, r)
    } else {
        (false, server.strip_prefix("http://")?)
    };
    let authority = rest.split('/').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (h.trim_matches(['[', ']']).to_string(), p.parse().ok()?),
        _ => (authority.to_string(), if https { 443 } else { 80 }),
    };
    Some(Link {
        scheme_https: https,
        host,
        port,
        license: map.get("license")?.clone(),
        token: map.get("token")?.clone(),
        local_port: map.get("port")?.parse().ok()?,
        fingerprint: map.get("fp").cloned().filter(|f| !f.is_empty()),
    })
}

// ─── Connexion au serveur (TLS épinglé) ───────────────────────────────────────

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Vérifie le certificat du serveur par son empreinte SHA-256 (certificat auto-signé :
/// aucune autorité ne peut le garantir, l'empreinte du lien le fait).
#[derive(Debug)]
struct Pinned {
    fingerprint: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

fn fingerprint_of(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if fingerprint_of(end_entity.as_ref()).eq_ignore_ascii_case(&self.fingerprint) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("empreinte du certificat différente".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

async fn connect(link: &Link) -> Result<Box<dyn Io>, String> {
    let tcp = tokio::net::TcpStream::connect((link.host.as_str(), link.port)).await.map_err(|e| e.to_string())?;
    if !link.scheme_https {
        return Ok(Box::new(tcp));
    }
    let fingerprint = link.fingerprint.clone().ok_or("empreinte du certificat absente du lien")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { fingerprint, provider }))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(link.host.clone()).map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp).await.map_err(|e| e.to_string())?;
    Ok(Box::new(tls))
}

/// Lit l'en-tête d'une réponse HTTP (jusqu'à la ligne vide) ; renvoie le code et l'en-tête.
async fn read_head(io: &mut Box<dyn Io>) -> Result<(u16, String), String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 || io.read(&mut byte).await.map_err(|e| e.to_string())? == 0 {
            return Err("réponse du serveur incomplète".into());
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).to_string();
    let code = text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("réponse du serveur illisible")?;
    Ok((code, text))
}

/// Requête simple (état, libération) ; renvoie le code et le corps.
async fn request(link: &Link, method: &str, path: &str) -> Result<(u16, String), String> {
    let mut io = connect(link).await?;
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", link.host);
    io.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let (code, _) = read_head(&mut io).await?;
    let mut body = String::new();
    let _ = io.read_to_string(&mut body).await;
    Ok((code, body))
}

/// Une connexion du logiciel sous licence : tunnel jusqu'au serveur de licences.
async fn relay(link: Link, mut local: tokio::net::TcpStream) -> Result<(), String> {
    let mut io = connect(&link).await?;
    let req = format!(
        "GET /licenses/tunnel/{} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: rusty-license\r\n\r\n",
        link.token, link.host
    );
    io.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let (code, _) = read_head(&mut io).await?;
    if code != 101 {
        return Err(format!("tunnel refusé ({code})"));
    }
    tokio::io::copy_bidirectional(&mut local, &mut io).await.map_err(|e| e.to_string())?;
    Ok(())
}

// ─── État partagé avec la fenêtre ─────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
struct Shared {
    /// État renvoyé par le serveur (`active`, `queued`, `ended`) et détail.
    state: String,
    position: Option<u64>,
    reason: Option<String>,
    local: Option<SocketAddr>,
    error: Option<String>,
}

/// Port local : `127.0.0.1`, sinon `127.0.0.2` (logiciel de licence local déjà à l'écoute).
async fn bind_local(port: u16) -> Result<tokio::net::TcpListener, String> {
    let mut last = String::new();
    for ip in ["127.0.0.1", "127.0.0.2"] {
        match tokio::net::TcpListener::bind((ip, port)).await {
            Ok(l) => return Ok(l),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

fn spawn_worker(link: Link, shared: Arc<Mutex<Shared>>, ctx: egui::Context) {
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread().enable_all().build() else { return };
        rt.block_on(async move {
            let set = |f: &dyn Fn(&mut Shared)| {
                if let Ok(mut s) = shared.lock() {
                    f(&mut s);
                }
                ctx.request_repaint();
            };
            match bind_local(link.local_port).await {
                Ok(listener) => {
                    set(&|s| s.local = listener.local_addr().ok());
                    let l2 = link.clone();
                    tokio::spawn(async move {
                        while let Ok((sock, _)) = listener.accept().await {
                            let l = l2.clone();
                            tokio::spawn(async move {
                                if let Err(e) = relay(l, sock).await {
                                    log::warn!("Licence : connexion du tunnel fermée ({e})");
                                }
                            });
                        }
                    });
                }
                Err(e) => set(&|s| s.error = Some(format!("port {} : {e}", link.local_port))),
            }
            // État de la demande toutes les 3 s.
            loop {
                match request(&link, "GET", &format!("/licenses/state/{}", link.token)).await {
                    Ok((200, body)) => {
                        let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                        set(&|s| {
                            s.state = v["state"].as_str().unwrap_or("").to_string();
                            s.position = v["position"].as_u64();
                            s.reason = v["reason"].as_str().map(str::to_string);
                            s.error = None;
                        });
                    }
                    Ok((404, _)) => set(&|s| {
                        s.state = "ended".into();
                        s.reason = Some("removed".into());
                    }),
                    Ok((code, _)) => set(&|s| s.error = Some(format!("serveur : {code}"))),
                    Err(e) => set(&|s| s.error = Some(e.clone())),
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        });
    });
}

/// Rend le poste (bouton « Libérer » ou fermeture de la fenêtre).
fn release(link: &Link) {
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
        let r = rt.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(5), request(link, "POST", &format!("/licenses/release/{}", link.token))).await });
        log::info!("Licence {} : poste rendu ({})", link.license, if matches!(r, Ok(Ok(_))) { "ok" } else { "serveur injoignable" });
    }
}

// ─── Fenêtre ──────────────────────────────────────────────────────────────────

struct Window {
    link: Link,
    lang: crate::lang::Lang,
    shared: Arc<Mutex<Shared>>,
    released: bool,
}

impl eframe::App for Window {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, Tone};
        let s = self.shared.lock().map(|s| s.clone()).unwrap_or_default();
        let l = &self.lang;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.label(Text::Heading.rich(l.tf("licenses.client_title", &[("name", &self.link.license)])).color(tk::TEXT_PRIMARY));
            ui.add_space(tk::SPACE_2);
            match s.state.as_str() {
                "active" => ui_kit::banner(ui, Tone::Success, &l.t("licenses.state_active"), None),
                "queued" => ui_kit::banner(ui, Tone::Warning, &l.tf("licenses.state_queued", &[("position", &s.position.unwrap_or(0).to_string())]), Some(&l.t("licenses.client_wait"))),
                "ended" => {
                    let key = match s.reason.as_deref() {
                        Some("idle") => "licenses.end_idle",
                        Some("max_duration") => "licenses.end_max",
                        Some("killed") => "licenses.end_killed",
                        Some("removed") => "licenses.end_removed",
                        _ => "licenses.end_released",
                    };
                    ui_kit::banner(ui, Tone::Info, &l.t(key), None)
                }
                _ => ui_kit::working(ui, &l.t("licenses.client_connecting")),
            }
            if let Some(a) = s.local {
                ui.label(Text::Body.rich(l.tf("licenses.client_local", &[("address", &a.to_string())])).color(tk::TEXT_SECONDARY));
            }
            if let Some(e) = &s.error {
                ui.label(Text::Caption.rich(e).color(tk::DANGER));
            }
            ui.add_space(tk::SPACE_3);
            if s.state != "ended" && ui_kit::button(ui, &l.t("licenses.release"), ButtonKind::Primary).clicked() {
                release(&self.link);
                self.released = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Fermer la fenêtre rend le poste : une session oubliée ne bloque personne.
        if !self.released {
            release(&self.link);
        }
    }
}

/// Lance l'assistant pour ce lien (fenêtre indépendante de l'application principale).
pub fn run(link_text: &str, lang: crate::lang::Lang) -> eframe::Result<()> {
    let Some(link) = parse_link(link_text) else {
        log::warn!("Lien de licence illisible");
        return Ok(());
    };
    log::info!("Assistant de licence : {} sur {}:{}", link.license, link.host, link.port);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([440.0, 240.0]).with_title(format!("Rusty Share - {}", link.license)),
        centered: true,
        ..Default::default()
    };
    let shared = Arc::new(Mutex::new(Shared::default()));
    eframe::run_native(
        "Rusty Share licence",
        options,
        Box::new(move |cc| {
            rusty_ui::install(&cc.egui_ctx);
            spawn_worker(link.clone(), shared.clone(), cc.egui_ctx.clone());
            Ok(Box::new(Window { link, lang, shared, released: false }))
        }),
    )
}

/// Associe les liens `rusty-share://` à ce programme, pour l'utilisateur courant (aucun
/// droit administrateur). Refait à chaque démarrage : suit le programme s'il a été déplacé.
pub fn register_protocol() {
    let Ok(exe) = std::env::current_exe() else { return };
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        let hkcu = winreg::RegKey::predef(HKEY_CURRENT_USER);
        let result = (|| -> std::io::Result<()> {
            let (key, _) = hkcu.create_subkey(r"Software\Classes\rusty-share")?;
            key.set_value("", &"URL:Rusty Share")?;
            key.set_value("URL Protocol", &"")?;
            let (cmd, _) = key.create_subkey(r"shell\open\command")?;
            cmd.set_value("", &format!("\"{}\" \"%1\"", exe.display()))?;
            Ok(())
        })();
        if let Err(e) = result {
            log::warn!("Lien rusty-share:// non enregistré : {e}");
        }
    }
    #[cfg(not(windows))]
    {
        // Linux : fichier .desktop de l'utilisateur + association du schéma.
        let Some(home) = std::env::var_os("HOME") else { return };
        let dir = std::path::Path::new(&home).join(".local/share/applications");
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=Rusty Share\nExec=\"{}\" %u\nNoDisplay=true\nMimeType=x-scheme-handler/rusty-share;\n",
            exe.display()
        );
        if std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(dir.join("rusty-share-link.desktop"), desktop)).is_ok() {
            let _ = std::process::Command::new("xdg-mime").args(["default", "rusty-share-link.desktop", "x-scheme-handler/rusty-share"]).output();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_read_back() {
        let text = crate::licenses::mount_link("https://pc.local:8443/", "cad 1", "a-b_c", 22350, Some("AB:CD"));
        let l = parse_link(&text).unwrap();
        assert_eq!(l, Link { scheme_https: true, host: "pc.local".into(), port: 8443, license: "cad 1".into(), token: "a-b_c".into(), local_port: 22350, fingerprint: Some("AB:CD".into()) });
        let plain = parse_link("rusty-share://mount?server=http%3A%2F%2F192.168.1.5%2F&license=x&token=t&port=1947").unwrap();
        assert_eq!((plain.scheme_https, plain.host.as_str(), plain.port, plain.fingerprint), (false, "192.168.1.5", 80, None));
        assert!(parse_link("rusty-share://autre?x=1").is_none());
        assert!(parse_link("https://exemple").is_none());
    }

    #[test]
    fn fingerprint_format_matches_the_server() {
        assert_eq!(fingerprint_of(b"abc").len(), 32 * 3 - 1);
        assert!(fingerprint_of(b"abc").starts_with("BA:78:16"));
    }
}
