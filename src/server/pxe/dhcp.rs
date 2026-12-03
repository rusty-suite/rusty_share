//! ProxyDHCP : répond **seulement** aux machines qui démarrent par le réseau (PXE) pour leur
//! dire où trouver le programme de démarrage. Aucune adresse IP n'est attribuée : le
//! serveur DHCP du réseau (box, routeur, serveur Windows) continue de le faire, les deux
//! fonctionnent ensemble.
//!
//! - Port 67 : réponse à la découverte (DHCPDISCOVER) d'un client PXE ;
//! - port 4011 : réponse à la demande au serveur de démarrage (DHCPREQUEST).
//!
//! Programme donné selon la machine : BIOS → `undionly.kpxe`, UEFI x86-64 → `ipxe.efi` ;
//! puis, quand c'est iPXE qui demande, l'adresse HTTP du menu.

use std::net::Ipv4Addr;

const MAGIC: [u8; 4] = [99, 130, 83, 99];
const DISCOVER: u8 = 1;
const REQUEST: u8 = 3;
const OFFER: u8 = 2;
const ACK: u8 = 5;

/// Ce qu'on a compris d'une demande PXE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PxeRequest {
    pub xid: [u8; 4],
    pub flags: [u8; 2],
    pub chaddr: [u8; 16],
    pub giaddr: [u8; 4],
    pub msg_type: u8,
    /// Architecture du client (option 93) : 0 = BIOS, 7 / 9 = UEFI x86-64…
    pub arch: u16,
    /// Le client est déjà iPXE (option 77 « iPXE ») : il veut le menu.
    pub ipxe: bool,
    /// Identifiant de la machine (option 97), renvoyé tel quel.
    pub uuid: Option<Vec<u8>>,
}

/// Lit une demande ; `None` si ce n'est pas une demande DHCP d'un client PXE.
pub fn parse(packet: &[u8]) -> Option<PxeRequest> {
    if packet.len() < 240 || packet[0] != 1 || packet[236..240] != MAGIC {
        return None;
    }
    let mut req = PxeRequest {
        xid: packet[4..8].try_into().ok()?,
        flags: packet[10..12].try_into().ok()?,
        chaddr: packet[28..44].try_into().ok()?,
        giaddr: packet[24..28].try_into().ok()?,
        msg_type: 0,
        arch: 0,
        ipxe: false,
        uuid: None,
    };
    let mut pxe = false;
    let mut pos = 240;
    while pos < packet.len() {
        let code = packet[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == 255 || pos + 1 >= packet.len() {
            break;
        }
        let len = packet[pos + 1] as usize;
        let Some(val) = packet.get(pos + 2..pos + 2 + len) else { break };
        match code {
            53 if len == 1 => req.msg_type = val[0],
            60 => pxe = val.starts_with(b"PXEClient"),
            93 if len >= 2 => req.arch = u16::from_be_bytes([val[0], val[1]]),
            77 => req.ipxe = val.windows(4).any(|w| w == b"iPXE"),
            97 => req.uuid = Some(val.to_vec()),
            _ => {}
        }
        pos += 2 + len;
    }
    (pxe && matches!(req.msg_type, DISCOVER | REQUEST)).then_some(req)
}

/// Programme de démarrage à donner (`None` : architecture non prise en charge).
pub fn boot_file(req: &PxeRequest, menu_url: &str) -> Option<String> {
    if req.ipxe {
        return Some(menu_url.to_string());
    }
    match req.arch {
        0 => Some("undionly.kpxe".into()),
        7 | 9 => Some("ipxe.efi".into()),
        _ => None,
    }
}

/// Réponse ProxyDHCP : aucune adresse attribuée (`yiaddr` = 0), le serveur de démarrage et le
/// programme à charger. Type OFFER sur le port 67, ACK sur le port 4011.
pub fn reply(req: &PxeRequest, server: Ipv4Addr, file: &str) -> Vec<u8> {
    let mut p = vec![0u8; 236];
    p[0] = 2; // réponse
    p[1] = 1; // Ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&req.xid);
    p[10..12].copy_from_slice(&req.flags);
    p[20..24].copy_from_slice(&server.octets()); // siaddr : serveur TFTP
    p[24..28].copy_from_slice(&req.giaddr);
    p[28..44].copy_from_slice(&req.chaddr);
    let name = file.as_bytes();
    let n = name.len().min(127);
    p[108..108 + n].copy_from_slice(&name[..n]);
    p.extend_from_slice(&MAGIC);
    let msg = if req.msg_type == DISCOVER { OFFER } else { ACK };
    p.extend_from_slice(&[53, 1, msg]);
    p.extend_from_slice(&[54, 4]);
    p.extend_from_slice(&server.octets());
    p.extend_from_slice(&[60, 9]);
    p.extend_from_slice(b"PXEClient");
    // Option 43 : PXE_DISCOVERY_CONTROL = 8 (prendre directement le fichier indiqué).
    p.extend_from_slice(&[43, 4, 6, 1, 8, 255]);
    if let Some(u) = req.uuid.as_ref().filter(|u| u.len() < 250) {
        p.push(97);
        p.push(u.len() as u8);
        p.extend_from_slice(u);
    }
    p.push(255);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Demande PXE de test (type, architecture, iPXE ou non).
    pub(crate) fn request(msg: u8, arch: u16, ipxe: bool) -> Vec<u8> {
        let mut p = vec![0u8; 236];
        p[0] = 1;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&[1, 2, 3, 4]);
        p[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        p.extend_from_slice(&MAGIC);
        p.extend_from_slice(&[53, 1, msg]);
        p.extend_from_slice(&[60, 32]);
        p.extend_from_slice(b"PXEClient:Arch:00007:UNDI:003016");
        p.extend_from_slice(&[93, 2]);
        p.extend_from_slice(&arch.to_be_bytes());
        p.extend_from_slice(&[97, 3, 0, 1, 2]);
        if ipxe {
            p.extend_from_slice(&[77, 4]);
            p.extend_from_slice(b"iPXE");
        }
        p.push(255);
        p
    }

    #[test]
    fn pxe_requests_are_understood() {
        let r = parse(&request(1, 7, false)).unwrap();
        assert_eq!((r.msg_type, r.arch, r.ipxe, r.xid), (1, 7, false, [1, 2, 3, 4]));
        assert_eq!(boot_file(&r, "http://m"), Some("ipxe.efi".into()));
        assert_eq!(boot_file(&parse(&request(1, 0, false)).unwrap(), "http://m"), Some("undionly.kpxe".into()));
        assert_eq!(boot_file(&parse(&request(3, 7, true)).unwrap(), "http://m"), Some("http://m".into()));
        assert_eq!(boot_file(&parse(&request(1, 11, false)).unwrap(), "http://m"), None, "ARM64 : pas encore");
        // Pas un client PXE (pas d'option 60) : ignoré.
        let mut not_pxe = request(1, 0, false);
        let at = not_pxe.windows(9).position(|w| w == b"PXEClient").unwrap();
        not_pxe[at] = b'X';
        assert!(parse(&not_pxe).is_none());
        assert!(parse(&[0u8; 10]).is_none());
    }

    #[test]
    fn reply_gives_no_address_and_points_to_the_boot_file() {
        let req = parse(&request(1, 0, false)).unwrap();
        let p = reply(&req, Ipv4Addr::new(192, 168, 1, 10), "undionly.kpxe");
        assert_eq!(p[0], 2);
        assert_eq!(&p[16..20], &[0, 0, 0, 0], "aucune adresse attribuée");
        assert_eq!(&p[20..24], &[192, 168, 1, 10]);
        assert_eq!(&p[4..8], &[1, 2, 3, 4]);
        assert!(p[108..].starts_with(b"undionly.kpxe\0"));
        assert_eq!(&p[236..240], &MAGIC);
        let opts = &p[240..];
        assert!(opts.starts_with(&[53, 1, OFFER]));
        assert!(opts.windows(9).any(|w| w == b"PXEClient"));
        assert!(opts.windows(5).any(|w| w == [97, 3, 0, 1, 2]), "identifiant renvoyé");
        let ack = reply(&parse(&request(3, 0, false)).unwrap(), Ipv4Addr::LOCALHOST, "x");
        assert!(ack[240..].starts_with(&[53, 1, ACK]));
    }
}
