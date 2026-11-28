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
- **Web page**: sign in, browse, download, send files, create folders, rename, delete
  (according to your rights). Administrators also get a web administration page.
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
  address), pages contain no JavaScript and use a strict Content Security Policy, forms
  are protected against cross-site requests, session cookies are HttpOnly and SameSite.
- An address is blocked for 5 minutes after 8 failed sign-ins.
- Rights are read again on every request: a change applies immediately.

## Windows network drive

Windows mounts WebDAV over HTTPS only if it trusts the certificate. In **Server**, save
the certificate and install it on the client computer as a *trusted root certification
authority*, then map `https://<name>.local:8443/dav/<share>/` as a network drive.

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
  servis en téléchargement, aucun JavaScript, blocage après essais ratés.
- 7 langues, interface Rusty Suite, mise à jour vérifiée, **portable**.
