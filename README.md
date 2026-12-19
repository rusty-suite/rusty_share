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
  An address typed without `https://` (as browsers do for an IP) is redirected.
- **Network name**: the server announces `<name>.local` (mDNS), resolved by Windows 10+,
  macOS, Linux, Android and iOS; can be turned off.
- **Dedicated network card**: optionally serve on one chosen card only (listening,
  announcement and certificate), to keep the share apart from the other networks.
- **ISO library** (*ISO / PXE* tab), kept apart from the document shares: its own folder,
  its own web page (`/iso`) and its own access (accounts, or optionally anyone on the local
  network). Every disk image (.iso, .img) of the folder and its subfolders, with size, date
  and SHA-256 fingerprint (computed in the background, cached), plus a `SHA256SUMS` file.
  Only disk images are served. Downloads can resume.
- **Network boot (PXE)**, a service separate from sharing: computers on the network boot
  from the library images (ProxyDHCP that gives no address, TFTP with the official iPXE,
  automatic menu; Linux kernels read straight from the ISO, other images booted whole).
  Secure Boot must be off on the computers that boot.
- Start the server when the program opens (setting on the server page).
- 7 languages, Rusty Suite interface, built-in verified update (signature checked),
  F1 keyboard help, signed badge and log export in About, **portable**.

## Shared license keys

A license dongle (CodeMeter, Sentinel/HASP, FlexLM…) stays plugged into the Rusty Share
computer, where the maker's license software runs in network-server mode: it is the only
one talking to the dongle. Rusty Share relays that license server through an encrypted
tunnel, to allowed accounts only.

- **Licenses** tab: maker, license server address and port, number of seats (those of the
  purchased license, never exceeded), release after inactivity, maximum session duration,
  allowed accounts, and a live view of the queue (seats in use, waiting requests, average
  wait, average session, average connection time) with an **End** button.
- Web page **Licenses**: **Mount on my computer** opens the Rusty Share assistant on the
  user's computer (`rusty-share://` link, registered for the user at startup). It opens a
  local port (`127.0.0.1`, or `127.0.0.2` if a local license service already uses it) linked
  to the tunnel; set the licensed software to look for its license server there. Closing the
  assistant or **Release** frees the seat.
- Fair queue: when every seat is in use, requests wait their turn and get the seat
  automatically; an unused seat is freed after the chosen delay; administrators see the
  queue at `/admin/licenses` (refreshed every 5 s) and can end a session.
- Security: accounts only (never access keys), per-license permission, CSRF token, random
  tunnel token (never logged), server certificate checked by its fingerprint.

## Security

- Passwords stored as Argon2id hashes only. Sign-in with a key is checked against its
  SHA-256 fingerprint; the key itself is kept in the server's data folder so that its
  connection link can be shown and copied again (« New link » revokes it).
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

## Access from outside (off by default)

In **Server**, *Allow access from the Internet* shows a risk warning, then asks the router
(UPnP) to forward the server port and removes it when the server stops. If the router
refuses or has no UPnP, the exact rule to add by hand is shown (protocol, port, local IP).
The public address comes from the router; only if you allow it, one request to
`https://api.ipify.org` is made once per activation. HTTPS is required.

Safer: **reverse proxy** with a domain name and a recognised certificate (Caddy example):
point a domain to your public address, forward ports 80 and 443 of the router to the
proxy computer, and use `share.example.org { reverse_proxy https://127.0.0.1:8443 { transport http { tls_insecure_skip_verify } } }`
(the proxy talks to Rusty Share on the local machine). Then keep the Rusty Share port closed
on the router.

## Licence

GNU GPL v3 or later.

---

# Rusty Share (français)

Partagez des dossiers et des lecteurs entiers (clés USB, disques externes) sur le réseau
local depuis un seul programme portable : page web pour tout navigateur, et WebDAV pour
monter un partage en lecteur réseau. Accès par compte ou par clé, droit par partage.

- HTTPS par défaut (certificat auto-signé, empreinte affichée), désactivable ; une
  adresse tapée sans `https://` est redirigée.
- Nom sur le réseau `<nom>.local` (mDNS), désactivable.
- Carte réseau dédiée au choix : le serveur n'écoute que sur elle.
- Mots de passe en Argon2id, liens des clés réaffichables (« Nouveau lien » révoque),
  chemins vérifiés, fichiers
  servis en téléchargement (aperçu limité à une liste de types, isolé), aucun script en
  ligne, blocage après essais ratés.
- Vue web : envoi par glisser-déposer, bouton Télécharger (dossier = zip), déplacement
  par glisser-déposer, flèches précédent / suivant, Ctrl+Z, corbeille interne,
  aperçu (images, PDF, audio, vidéo, texte, Markdown rendu ou texte brut).
- **Bibliothèque ISO** (onglet *ISO / PXE*), séparée des partages de documents : son propre
  dossier, sa propre page web (`/iso`) et son propre accès (comptes, ou au choix toute
  personne du réseau local). Toutes les images disque (.iso, .img) du dossier et de ses
  sous-dossiers, avec taille, date et empreinte SHA-256 (calculée en arrière-plan,
  mémorisée), et un fichier `SHA256SUMS`. Seules les images sont servies. Les
  téléchargements reprennent après une coupure.
- **Démarrage réseau (PXE)**, service séparé du partage : les ordinateurs du réseau
  démarrent sur les images de la bibliothèque (ProxyDHCP qui n'attribue aucune adresse,
  TFTP avec iPXE officiel, menu automatique ; noyaux Linux lus dans l'ISO, autres images
  démarrées entières). Le démarrage sécurisé doit être désactivé sur ces ordinateurs.
- Démarrage du serveur à l'ouverture du programme (réglage de la page Serveur).
- 7 langues, interface Rusty Suite, mise à jour vérifiée (signature contrôlée), aide F1,
  sceau signé et export du journal dans À propos, **portable**.

## Clés de licence partagées

Une clé de licence (CodeMeter, Sentinel/HASP, FlexLM…) reste branchée sur l'ordinateur de
Rusty Share, où le logiciel de licence du fabricant tourne en mode serveur réseau : lui seul
parle à la clé. Rusty Share relaie ce serveur de licences par un tunnel chiffré, aux seuls
comptes autorisés.

- Onglet **Licences** : fabricant, adresse et port du serveur de licences, nombre de postes
  (ceux de la licence achetée, jamais dépassés), libération après inactivité, durée maximale
  d'une session, comptes autorisés, et vue en direct de la file (postes occupés, demandes en
  attente, attente moyenne, session moyenne, temps moyen de connexion) avec un bouton
  **Terminer**.
- Page web **Licences** : **Monter sur ma machine** ouvre l'assistant Rusty Share sur
  l'ordinateur de l'utilisateur (lien `rusty-share://`, enregistré pour l'utilisateur au
  démarrage). Il ouvre un port local (`127.0.0.1`, ou `127.0.0.2` si un service de licence
  local l'occupe déjà) relié au tunnel ; le logiciel sous licence y cherche son serveur.
  Fermer l'assistant ou **Libérer** rend le poste.
- File d'attente équitable : quand tous les postes sont pris, les demandes attendent leur
  tour et reçoivent le poste automatiquement ; un poste inutilisé est libéré après le délai
  choisi ; les administrateurs voient la file sur `/admin/licenses` (rafraîchie toutes les
  5 s) et peuvent terminer une session.
- Sécurité : comptes seulement (jamais les clés d'accès), droit par licence, jeton CSRF,
  jeton de tunnel aléatoire (jamais journalisé), certificat du serveur vérifié par son
  empreinte.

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

## Accès depuis l'extérieur (désactivé par défaut)

Dans **Serveur**, *Autoriser l'accès depuis Internet* affiche un avertissement de risque,
puis demande au routeur (UPnP) de rediriger le port et le retire à l'arrêt du serveur. Si le
routeur refuse ou n'a pas d'UPnP, la règle à ajouter à la main est indiquée (protocole,
port, IP locale). L'adresse publique vient du routeur ; seulement si vous l'autorisez, une
requête à `https://api.ipify.org` est faite une fois par activation. HTTPS est exigé.

Plus sûr : un **reverse proxy** avec un nom de domaine et un certificat reconnu (exemple
Caddy) : faites pointer un domaine vers votre adresse publique, redirigez les ports 80 et 443
du routeur vers l'ordinateur du proxy, et utilisez
`partage.exemple.org { reverse_proxy https://127.0.0.1:8443 { transport http { tls_insecure_skip_verify } } }`
(le proxy parle à Rusty Share sur la machine locale). Laissez alors le port de Rusty Share
fermé sur le routeur.
