//! Redirection HTTP → HTTPS sur le même port.
//!
//! En HTTPS, le serveur n'écoute que du TLS. Or un navigateur à qui l'on tape
//! `192.168.1.10:8443` (sans `https://`) essaie d'abord `http://` : les navigateurs ne
//! passent pas automatiquement en HTTPS pour une adresse IP. Le serveur recevait alors du
//! texte au lieu d'une poignée de main TLS et coupait la connexion : la page ne s'ouvrait
//! pas, ou la connexion échouait depuis un autre appareil.
//!
//! Cet accepteur regarde le premier octet de chaque connexion, sans le consommer : `0x16`
//! ouvre une poignée de main TLS, qui suit son cours normal. Tout le reste est traité comme
//! une requête HTTP en clair, à laquelle on répond par une redirection permanente vers la
//! même adresse en `https://`, puis la connexion est fermée.

use axum_server::accept::Accept;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Premier octet d'un enregistrement TLS « handshake ».
const TLS_HANDSHAKE: u8 = 0x16;
/// Taille maximale lue pour l'en-tête d'une requête en clair.
const MAX_HEAD: usize = 8 * 1024;
/// Délai laissé au client pour envoyer son premier octet, puis son en-tête.
const WAIT: Duration = Duration::from_secs(10);

/// Accepteur placé avant TLS : laisse passer le TLS, redirige le HTTP en clair.
#[derive(Clone, Copy, Debug, Default)]
pub struct HttpToHttps;

impl<S: Send + 'static> Accept<TcpStream, S> for HttpToHttps {
    type Stream = TcpStream;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(TcpStream, S)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        Box::pin(async move {
            let mut first = [0u8; 1];
            let n = tokio::time::timeout(WAIT, stream.peek(&mut first)).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            if n == 0 || first[0] == TLS_HANDSHAKE {
                return Ok((stream, service));
            }
            redirect(stream).await;
            // Erreur volontaire : le serveur abandonne simplement cette connexion.
            Err(io::Error::other("requête HTTP en clair redirigée vers HTTPS"))
        })
    }
}

/// Lit l'en-tête de la requête en clair et répond par une redirection vers HTTPS.
async fn redirect(mut stream: TcpStream) {
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let read = async {
        while head.len() < MAX_HEAD && !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
    };
    if tokio::time::timeout(WAIT, read).await.is_err() {
        return;
    }
    let response = match location(&String::from_utf8_lossy(&head)) {
        Some(loc) => format!("HTTP/1.1 301 Moved Permanently\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        None => "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    };
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Adresse HTTPS équivalente à la requête : `https://<Host><chemin>`. `None` si l'en-tête
/// est invalide ; l'hôte et le chemin sont filtrés pour qu'aucun caractère ne puisse
/// injecter un autre en-tête dans la réponse.
pub(super) fn location(head: &str) -> Option<String> {
    let mut lines = head.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let (_method, path) = (request.next()?, request.next()?);
    let host = lines.find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("host")).map(|(_, v)| v.trim()))?;
    let host_ok = valid_host(host);
    let path_ok = path.starts_with('/') && path.chars().all(|c| c.is_ascii_graphic());
    (host_ok && path_ok).then(|| format!("https://{host}{path}"))
}

/// En-tête `Host` sûr à recopier dans une adresse ou un en-tête de réponse : nom, IPv4
/// ou IPv6 entre crochets, port éventuel ; rien qui puisse changer de chemin ou d'en-tête.
pub(super) fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 255 && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

#[cfg(test)]
mod tests {
    use super::location;

    #[test]
    fn plain_request_maps_to_the_same_https_address() {
        let head = "GET /files/docs/?x=1 HTTP/1.1\r\nHost: 192.168.1.10:8443\r\nUser-Agent: t\r\n\r\n";
        assert_eq!(location(head).as_deref(), Some("https://192.168.1.10:8443/files/docs/?x=1"));
        assert_eq!(location("GET / HTTP/1.1\r\nhost: [fe80::1]:8443\r\n\r\n").as_deref(), Some("https://[fe80::1]:8443/"));
    }

    #[test]
    fn suspicious_host_or_path_is_refused() {
        assert_eq!(location("GET / HTTP/1.1\r\n\r\n"), None, "sans Host");
        assert_eq!(location("GET / HTTP/1.1\r\nHost: a.b/evil\r\n\r\n"), None);
        assert_eq!(location("GET //evil HTTP/1.1\r\nHost: a b\r\n\r\n"), None);
        assert_eq!(location("GET evil HTTP/1.1\r\nHost: pc.local\r\n\r\n"), None);
    }
}
