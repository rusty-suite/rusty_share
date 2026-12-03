//! Serveur TFTP en lecture seule (RFC 1350), pour le premier programme de démarrage (iPXE).
//! Options `blksize` (RFC 2348) et `tsize` (RFC 2349) : les micrologiciels PXE s'en servent
//! pour aller plus vite. Seuls les fichiers fournis (programmes iPXE intégrés) sont servis :
//! aucun accès au disque.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const RRQ: u16 = 1;
const DATA: u16 = 3;
const ACK: u16 = 4;
const ERROR: u16 = 5;
const OACK: u16 = 6;
/// Taille de bloc par défaut et bornes acceptées.
const BLOCK: usize = 512;
const MAX_BLOCK: usize = 1468;
const RETRIES: u32 = 5;
const WAIT: Duration = Duration::from_secs(1);

/// Fichiers servis : nom → contenu.
pub type Files = Arc<HashMap<String, &'static [u8]>>;

/// Demande de lecture : fichier et options.
#[derive(Debug, PartialEq, Eq)]
pub struct ReadRequest {
    pub file: String,
    pub blksize: Option<usize>,
    pub tsize: bool,
}

pub fn parse_rrq(p: &[u8]) -> Option<ReadRequest> {
    if p.len() < 4 || u16::from_be_bytes([p[0], p[1]]) != RRQ {
        return None;
    }
    let fields: Vec<String> = p[2..].split(|b| *b == 0).map(|f| String::from_utf8_lossy(f).into_owned()).collect();
    let file = fields.first()?.trim_start_matches('/').to_string();
    let mut req = ReadRequest { file, blksize: None, tsize: false };
    let mut i = 2;
    while i + 1 < fields.len() {
        match fields[i].to_ascii_lowercase().as_str() {
            "blksize" => req.blksize = fields[i + 1].parse::<usize>().ok().map(|b| b.clamp(8, MAX_BLOCK)),
            "tsize" => req.tsize = true,
            _ => {}
        }
        i += 2;
    }
    Some(req)
}

fn error_packet(code: u16, msg: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&ERROR.to_be_bytes());
    p.extend_from_slice(&code.to_be_bytes());
    p.extend_from_slice(msg.as_bytes());
    p.push(0);
    p
}

/// Écoute sur `socket` (port 69) ; chaque transfert a son propre port (comme le prévoit TFTP).
pub async fn serve(socket: UdpSocket, files: Files) {
    let mut buf = vec![0u8; 1500];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else { continue };
        let Some(req) = parse_rrq(&buf[..n]) else { continue };
        let files = files.clone();
        let local = socket.local_addr().map(|a| a.ip()).unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into());
        tokio::spawn(async move {
            if let Err(e) = transfer(local, peer, req, files).await {
                log::info!("TFTP {peer} : {e}");
            }
        });
    }
}

async fn transfer(local: std::net::IpAddr, peer: SocketAddr, req: ReadRequest, files: Files) -> std::io::Result<()> {
    let sock = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
    sock.connect(peer).await?;
    let Some(data) = files.get(&req.file).copied() else {
        sock.send(&error_packet(1, "file not found")).await?;
        return Ok(());
    };
    log::info!("TFTP : {} envoyé à {peer}", req.file);
    let block = req.blksize.unwrap_or(BLOCK);
    let mut buf = vec![0u8; 1500];
    // Options acceptées : OACK, puis attente de l'accusé du bloc 0.
    if req.blksize.is_some() || req.tsize {
        let mut oack = OACK.to_be_bytes().to_vec();
        if let Some(b) = req.blksize {
            oack.extend_from_slice(format!("blksize\0{b}\0").as_bytes());
        }
        if req.tsize {
            oack.extend_from_slice(format!("tsize\0{}\0", data.len()).as_bytes());
        }
        if !send_until_ack(&sock, &oack, 0, &mut buf).await? {
            return Ok(());
        }
    }
    // Blocs numérotés à partir de 1 ; un bloc plus court que la taille termine le transfert.
    let mut number: u16 = 1;
    let mut offset = 0usize;
    loop {
        let end = (offset + block).min(data.len());
        let mut packet = DATA.to_be_bytes().to_vec();
        packet.extend_from_slice(&number.to_be_bytes());
        packet.extend_from_slice(&data[offset..end]);
        if !send_until_ack(&sock, &packet, number, &mut buf).await? {
            return Ok(());
        }
        if end - offset < block {
            return Ok(());
        }
        offset = end;
        number = number.wrapping_add(1);
    }
}

/// Envoie et attend l'accusé du bloc `number` (nouvel envoi si rien ne vient) ; `false` si le
/// client abandonne.
async fn send_until_ack(sock: &UdpSocket, packet: &[u8], number: u16, buf: &mut [u8]) -> std::io::Result<bool> {
    for _ in 0..RETRIES {
        sock.send(packet).await?;
        let deadline = tokio::time::Instant::now() + WAIT;
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, sock.recv(buf)).await {
            if n >= 4 {
                let op = u16::from_be_bytes([buf[0], buf[1]]);
                if op == ACK && u16::from_be_bytes([buf[2], buf[3]]) == number {
                    return Ok(true);
                }
                if op == ERROR {
                    return Ok(false);
                }
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_requests_and_options() {
        let p = b"\x00\x01undionly.kpxe\x00octet\x00blksize\x001468\x00tsize\x000\x00";
        assert_eq!(parse_rrq(p), Some(ReadRequest { file: "undionly.kpxe".into(), blksize: Some(1468), tsize: true }));
        assert_eq!(parse_rrq(b"\x00\x01/ipxe.efi\x00octet\x00").unwrap().file, "ipxe.efi");
        assert_eq!(parse_rrq(b"\x00\x01x\x00octet\x00blksize\x0099999\x00").unwrap().blksize, Some(MAX_BLOCK));
        assert!(parse_rrq(b"\x00\x02x\x00octet\x00").is_none(), "écriture refusée");
    }

    /// Transfert réel sur ce poste : options, blocs, dernier bloc court, fichier absent.
    #[tokio::test]
    async fn files_are_sent_block_by_block() {
        static DATA: [u8; 3000] = [7u8; 3000];
        let files: Files = Arc::new(HashMap::from([("boot.bin".to_string(), &DATA[..])]));
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(serve(server, files));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"\x00\x01boot.bin\x00octet\x00blksize\x001024\x00tsize\x000\x00", addr).await.unwrap();
        let mut buf = vec![0u8; 2000];
        let (n, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), OACK);
        assert!(String::from_utf8_lossy(&buf[2..n]).contains("tsize\u{0}3000"));
        client.send_to(&[0, 4, 0, 0], from).await.unwrap();
        let mut got = Vec::new();
        loop {
            let (n, _) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), DATA_OP);
            got.extend_from_slice(&buf[4..n]);
            client.send_to(&[0, 4, buf[2], buf[3]], from).await.unwrap();
            if n - 4 < 1024 {
                break;
            }
        }
        assert_eq!(got.len(), 3000);
        // Fichier absent : erreur 1.
        client.send_to(b"\x00\x01absent\x00octet\x00", addr).await.unwrap();
        let (_, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!((u16::from_be_bytes([buf[0], buf[1]]), u16::from_be_bytes([buf[2], buf[3]])), (ERROR, 1));
    }
    const DATA_OP: u16 = DATA;
}
