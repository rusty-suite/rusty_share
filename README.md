# Rusty Share

Share folders and whole drives (USB keys, external disks) on the local network, from a
single portable program: a web page for any browser, and WebDAV to mount a share as a
network drive. Access by account or by access key, with a right per share.
Part of the **Rusty Suite**.

*Français plus bas.*

## Features

- **Shares**: any folder or drive, with an optional read-only lock per share.
- **Access**: accounts (name + password) and access keys (secret links, no account
  needed), each with *no access*, *read* or *read and write* on each share.
- **Web page**: sign in, browse, create folders, rename, delete (according to your
  rights), and:
  - drag files from your computer to send them (progress bar, size limit setting);
  - **Download** button for the selected item (a folder becomes a streamed zip, with a
    size and item limit);
  - drag an item onto a folder (or onto the path) to move it;
  - back / forward arrows, **Ctrl+Z** undoes the last move, rename or delete; deleted
    items go to an internal trash (restorable, purged after N days);
  - preview of images, PDF, audio, video, text and Markdown (rendered safely, with a
    *Plain text* mode).
  Administrators also get a web administration page: add or remove accounts, change a
  role or a password, set the rights of each account and key on each share, create extra
  shares from folders already shared in the program (never from a typed path), and
  restart or stop the server (with a confirmation step). Every action is logged.
- **WebDAV**: mount `https://<server>/dav/<share>/` as a network drive (Windows,
  macOS, Linux, mobile apps). With a key, sign in as `key` with the key as password.
- **HTTPS by default** with a self-signed certificate created on first start (its
  SHA-256 fingerprint is shown to check it); can be turned off on a trusted network.
- **Network name**: the server announces `<name>.local` (mDNS), resolved by Windows 10+,
  macOS, Linux, Android and iOS; can be turned off.
- **Dedicated network card**: optionally serve on one chosen card only (listening,
  announcement and certificate), to keep the share apart from the other networks.
- 7 languages, Rusty Suite interface, built-in verified update, **portable**.

## Security

- Passwords stored as Argon2id hashes only; access keys stored as SHA-256 fingerprints
  (a key is shown once, when it is created).
- Requested paths are checked strictly: `..`, drive letters, alternate data streams and
  symbolic links leaving a share are refused.
- Files are always served as downloads (never displayed by the browser on the server's
  address; the only exception is the preview route, limited to an allow-list of content
  types and sandboxed), pages contain no inline script (a single script file served by
  the program, strict Content Security Policy), every modification is protected against
  cross-site requests, session cookies are HttpOnly and SameSite.
- An address is blocked for 5 minutes after 8 failed sign-ins.
- Rights are read again on every request: a change applies immediately.

## Windows network drive

Windows mounts WebDAV over HTTPS only if it trusts the certificate. In **Server**, save
the certificate and install it on the client computer as a *trusted root certification
authority*, then map `https://<name>.local:8443/dav/<share>/` as a network drive.

## Removing every trace

- **Windows firewall**: the first time the server starts, Windows asks to allow the
  program; accepting creates a rule that stays after the program is deleted. Open the
  settings (gear), section *Windows firewall*, and use **Remove the firewall rule**
  (administrator confirmation required). Only the rules of this exact program are
  touched, never those of other programs.
- **Certificate on other devices**: nothing is installed by this program, but if you
  installed the certificate on a client, remove it there: Windows `certmgr.msc` >
  *Trusted Root Certification Authorities* > *Certificates* (match the fingerprint shown
  in **Server**); macOS *Keychain Access*; Linux delete the `.crt` file from
  `/usr/local/share/ca-certificates/` and run `update-ca-certificates --fresh`.
- Data (accounts, keys, certificate) lives in the `rusty_share-data` folder: delete it to
  forget everything.

## Licence

GNU GPL v3 or later.

---

# Rusty Share (français)

Partagez des dossiers et des lecteurs entiers (clés USB, disques externes) sur le réseau
local depuis un seul programme portable : page web pour tout navigateur, et WebDAV pour
monter un partage en lecteur réseau. Accès par compte ou par clé, droit par partage.

- HTTPS par défaut (certificat auto-signé, empreinte affichée), désactivable.
- Nom sur le réseau `<nom>.local` (mDNS), désactivable.
- Carte réseau dédiée au choix : le serveur n'écoute que sur elle.
- Mots de passe en Argon2id, clés montrées une seule fois, chemins vérifiés, fichiers
  servis en téléchargement (aperçu limité à une liste de types, isolé), aucun script en
  ligne, blocage après essais ratés.
- Vue web : envoi par glisser-déposer, bouton Télécharger (dossier = zip), déplacement
  par glisser-déposer, flèches précédent / suivant, Ctrl+Z, corbeille interne,
  aperçu (images, PDF, audio, vidéo, texte, Markdown rendu ou texte brut).
- 7 langues, interface Rusty Suite, mise à jour vérifiée, **portable**.

## Ne laisser aucune trace

- **Pare-feu Windows** : au premier démarrage du serveur, Windows demande d'autoriser le
  programme ; accepter crée une règle qui reste après la suppression du programme. Ouvrez
  les paramètres (rouage), section *Pare-feu Windows*, et cliquez sur **Retirer la règle
  du pare-feu** (confirmation administrateur requise). Seules les règles de ce programme
  exact sont touchées, jamais celles d'autres programmes.
- **Certificat sur les autres appareils** : ce programme n'installe rien, mais si vous
  avez installé le certificat sur un poste, retirez-le là-bas : Windows `certmgr.msc` >
  *Autorités de certification racines de confiance* > *Certificats* (comparez l'empreinte
  affichée dans **Serveur**) ; macOS *Trousseau d'accès* ; Linux supprimez le fichier
  `.crt` de `/usr/local/share/ca-certificates/` puis `update-ca-certificates --fresh`.
- Les données (comptes, clés, certificat) sont dans le dossier `rusty_share-data` :
  supprimez-le pour tout oublier.
