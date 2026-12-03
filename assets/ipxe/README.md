# iPXE (programmes de démarrage réseau)

Fichiers officiels du projet iPXE, distribués sans modification et servis en TFTP par le
démarrage réseau (PXE) de Rusty Share.

- Source : https://boot.ipxe.org/ (version 2.0.0+ (g21f9c), téléchargés le 2026-12-03)
- Code source : https://github.com/ipxe/ipxe
- Licence : GNU GPL v2 (avec l'exception UBDL pour certains fichiers) — https://ipxe.org/licensing

| Fichier | Machines | SHA-256 |
|---|---|---|
| `undionly.kpxe` | BIOS (legacy) | `22aeb3c68f68ac24bb7fd68df7196464765b6391f9eee3d16398e69524491ab5` |
| `ipxe.efi` | UEFI x86-64 | `52267acfe80d468f7bc17aab7eccd03dcef777fb2d09e7de051a07ceda55277c` |
| `snponly.efi` | UEFI x86-64 (pilote réseau du micrologiciel) | `601146ffef78160da739ba56acc6f970c6f0b6c6e7dd7c7f5e2d2b6aa696e1a7` |

Ces programmes ne sont pas signés par Microsoft : le démarrage sécurisé (Secure Boot) doit
être désactivé sur les machines qui démarrent par le réseau.
