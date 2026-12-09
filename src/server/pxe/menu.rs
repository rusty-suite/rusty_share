//! Menu iPXE et démarrage de chaque image de la bibliothèque.
//!
//! Pour les distributions Linux courantes, le noyau et l'initrd sont lus **dans** l'ISO et
//! démarrés avec les bons paramètres (le système va ensuite chercher le reste de l'image en
//! HTTP). Pour les autres images, iPXE démarre l'ISO entière (`sanboot`), ce qui convient
//! aux petits outils et à une partie des images.

use super::iso9660::Iso;
use crate::server::iso::IsoFile;

/// Identifiant court et stable d'une image (dans les adresses et le menu, jamais un chemin).
pub fn image_id(rel: &str) -> String {
    rusty_server_hash(rel)[..12].to_string()
}

fn rusty_server_hash(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Libellé sûr pour un script iPXE : lettres, chiffres et quelques signes seulement (un
/// nom de fichier ne doit jamais pouvoir ajouter une commande au script).
pub fn safe_label(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_alphanumeric() || " ._-()+".contains(c) { c } else { '_' }).collect();
    s.chars().take(60).collect()
}

/// Façon de démarrer une image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Boot {
    /// Noyau et initrd(s) lus dans l'ISO, et paramètres du noyau.
    Linux { name: &'static str, kernel: String, initrds: Vec<String>, args: String },
    /// ISO entière démarrée par iPXE.
    Sanboot,
}

/// Reconnaît une distribution Linux d'après les fichiers de l'image. `files` : adresse HTTP
/// de base des fichiers de l'ISO (se termine par `/`), `iso_url` : adresse de l'ISO entière.
pub fn detect(iso: &mut Iso, files: &str, iso_url: &str) -> Boot {
    // Ubuntu, Linux Mint, Pop!_OS… (casper) : l'ISO est téléchargée en mémoire.
    if let (true, Some((i, _))) = (iso.find("casper/vmlinuz").is_some(), iso.first(&["casper/initrd", "casper/initrd.lz", "casper/initrd.gz", "casper/initrd.img"])) {
        return Boot::Linux { name: "casper", kernel: "casper/vmlinuz".into(), initrds: vec![i], args: format!("boot=casper ip=dhcp url={iso_url} ---") };
    }
    // Debian Live (noms avec version : vmlinuz-6.1.0-…, initrd.img-…).
    let live = iso.list("live");
    if let (Some(k), Some(i)) = (live.iter().find(|n| n.starts_with("vmlinuz")), live.iter().find(|n| n.starts_with("initrd"))) {
        return Boot::Linux { name: "debian-live", kernel: format!("live/{k}"), initrds: vec![format!("live/{i}")], args: format!("boot=live components ip=dhcp fetch={files}live/filesystem.squashfs") };
    }
    // Arch Linux et SystemRescue (archiso) : le reste est lu en HTTP depuis l'ISO.
    for (base, kernel, initrd, name) in [("arch", "arch/boot/x86_64/vmlinuz-linux", "arch/boot/x86_64/initramfs-linux.img", "archiso"), ("sysresccd", "sysresccd/boot/x86_64/vmlinuz", "sysresccd/boot/x86_64/sysresccd.img", "systemrescue")] {
        if iso.find(kernel).is_some() && iso.find(initrd).is_some() {
            return Boot::Linux { name, kernel: kernel.into(), initrds: vec![initrd.into()], args: format!("archisobasedir={base} archiso_http_srv={files} ip=dhcp checksum=n") };
        }
    }
    // Fedora, RHEL, Rocky, Alma… : image « live » ou programme d'installation.
    if iso.find("images/pxeboot/vmlinuz").is_some() && iso.find("images/pxeboot/initrd.img").is_some() {
        let args = if iso.find("LiveOS/squashfs.img").is_some() { format!("root=live:{iso_url} rd.live.image ip=dhcp") } else { format!("inst.stage2={files} ip=dhcp") };
        return Boot::Linux { name: "fedora", kernel: "images/pxeboot/vmlinuz".into(), initrds: vec!["images/pxeboot/initrd.img".into()], args };
    }
    Boot::Sanboot
}

/// Menu iPXE : une entrée par image, puis « démarrer sur le disque ».
pub fn menu_script(base: &str, images: &[IsoFile], title: &str, local_disk: &str) -> String {
    let mut s = String::from("#!ipxe\n:start\n");
    s.push_str(&format!("menu {}\n", safe_label(title)));
    for f in images {
        let label = if f.folder().is_empty() { f.name().to_string() } else { format!("{} ({})", f.name(), f.folder()) };
        s.push_str(&format!("item i{} {}\n", image_id(&f.rel), safe_label(&label)));
    }
    s.push_str(&format!("item --gap --\nitem exit {}\n", safe_label(local_disk)));
    s.push_str("choose --default exit --timeout 60000 target || goto exit\n");
    s.push_str(&format!("iseq ${{target}} exit && goto exit || chain {base}/pxe/boot/${{target}}.ipxe || goto failed\n"));
    // Échec du démarrage (noyau, initrd, image) : le message d'iPXE et son code restent à
    // l'écran au lieu de revenir aussitôt au menu (texte ASCII : la police d'iPXE n'a pas
    // les accents).
    s.push_str(":failed\necho\n");
    s.push_str("echo Echec du demarrage de cette image (erreur ${errno}) : https://ipxe.org/err/${errno}\n");
    s.push_str("echo Le journal de Rusty Share indique la cause cote serveur.\n");
    s.push_str("prompt --timeout 120000 Appuyez sur une touche pour revenir au menu... ||\n");
    s.push_str("goto start\n");
    s.push_str(":exit\nexit\n");
    s
}

/// Script de démarrage d'une image.
pub fn boot_script(boot: &Boot, files: &str, iso_url: &str) -> String {
    match boot {
        Boot::Linux { kernel, initrds, args, .. } => {
            // En UEFI, le noyau doit recevoir le nom de chaque initrd (`initrd=…`).
            let names: Vec<String> = initrds.iter().map(|i| format!("initrd={}", i.rsplit('/').next().unwrap_or(i))).collect();
            let mut s = format!("#!ipxe\nkernel {files}{kernel} {} {args}\n", names.join(" "));
            for i in initrds {
                s.push_str(&format!("initrd {files}{i}\n"));
            }
            s.push_str("boot\n");
            s
        }
        Boot::Sanboot => format!("#!ipxe\nsanboot --no-describe --keep {iso_url}\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_cannot_inject_commands() {
        assert_eq!(safe_label("ubuntu 24.04.iso"), "ubuntu 24.04.iso");
        assert_eq!(safe_label("x\nchain http://evil"), "x_chain http___evil");
        assert_eq!(safe_label("a;b&&c${x}"), "a_b__c__x_");
        assert_eq!(image_id("Linux/ubuntu.iso").len(), 12);
        assert_ne!(image_id("a.iso"), image_id("b.iso"));
    }

    #[test]
    fn ubuntu_images_boot_kernel_and_initrd_from_the_iso() {
        let path = std::env::temp_dir().join(format!("rs_menu_{}.iso", std::process::id()));
        std::fs::write(&path, crate::server::pxe::iso9660::tests::sample_iso()).unwrap();
        let mut iso = Iso::open(&path).unwrap();
        let boot = detect(&mut iso, "http://10.0.0.2:8069/pxe/f/abc/", "http://10.0.0.2:8069/pxe/iso/abc");
        assert_eq!(boot, Boot::Linux { name: "casper", kernel: "casper/vmlinuz".into(), initrds: vec!["casper/initrd".into()], args: "boot=casper ip=dhcp url=http://10.0.0.2:8069/pxe/iso/abc ---".into() });
        let script = boot_script(&boot, "http://10.0.0.2:8069/pxe/f/abc/", "x");
        assert!(script.starts_with("#!ipxe\nkernel http://10.0.0.2:8069/pxe/f/abc/casper/vmlinuz initrd=initrd boot=casper"));
        assert!(script.contains("\ninitrd http://10.0.0.2:8069/pxe/f/abc/casper/initrd\nboot\n"));
        assert_eq!(boot_script(&Boot::Sanboot, "f", "http://s/pxe/iso/x"), "#!ipxe\nsanboot --no-describe --keep http://s/pxe/iso/x\n");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn menu_lists_images_and_local_disk() {
        let f = IsoFile { rel: "Linux/ubuntu.iso".into(), path: "x".into(), size: 1, modified: 0 };
        let m = menu_script("http://10.0.0.2:8069", &[f], "Rusty Share", "Démarrer sur le disque");
        assert!(m.starts_with("#!ipxe\n"));
        assert!(m.contains(&format!("item i{} ubuntu.iso (Linux)\n", image_id("Linux/ubuntu.iso"))));
        assert!(m.contains("chain http://10.0.0.2:8069/pxe/boot/${target}.ipxe || goto failed"));
        // Un échec reste à l'écran avec son code, puis retour au menu.
        assert!(m.contains(":failed\n") && m.contains("${errno}") && m.contains("prompt --timeout"));
        assert!(m.contains("item exit Démarrer sur le disque\n"));
    }
}
