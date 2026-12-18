# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

## [0.13.0] - 2026-12-19

### Ajouté
- Accès : le lien de connexion sans mot de passe de chaque clé reste visible et se copie à tout moment, dans l'application (onglet Accès) comme dans la page d'administration web, avec l'adresse par laquelle on joint le serveur. « Nouveau lien » le remplace et révoque l'ancien. Une clé créée avant cette version n'a que son empreinte : son lien ne peut pas être réaffiché, un nouveau lien s'en charge.
- Accès (application) : bouton « Changer le mot de passe » sur chaque compte. Le droit sur chaque partage reste réglable sur la carte du compte.
- Serveur en service (« Démarrer avec l'ordinateur ») : le bouton du haut l'arrête et le redémarre, et l'état affiche « En marche (service) ». Avant, la fenêtre indiquait « Arrêté » sans permettre d'arrêter le serveur.

### Corrigé
- Connexion par l'adresse IP : en HTTPS, une adresse tapée sans `https://` (ce que font les navigateurs pour une IP) arrivait en HTTP sur le port chiffré et la connexion était coupée. Le serveur répond maintenant par une redirection vers la même adresse en `https://`.
- Mode service : les boutons « Arrêter » et « Redémarrer » de la page d'administration web étaient sans effet ; ils arrêtent ou relancent maintenant le service.

## [0.12.2] - 2026-12-14

### Corrigé
- Vue web : un envoi refusé (session expirée, lecture seule, fichier trop gros…) affiche de nouveau son message. Le serveur fermait la connexion sans lire le reste de l'envoi et le navigateur ne recevait qu'une erreur réseau ; il lit maintenant et jette ce reste (8 Mo et 5 s au plus) avant de répondre.

## [0.12.1] - 2026-12-14

### Modifié
- Windows : plus aucun outil système lancé (PowerShell, `netstat`, `tasklist`, `sc`, `taskkill`, `net session`). Les règles du pare-feu sont lues, créées et supprimées par l'API COM du pare-feu ; les ports du PXE, les programmes et les services qui les tiennent sont lus par l'API Windows. Ces lancements, notamment PowerShell avec `-EncodedCommand`, faisaient réagir les antivirus.
- Actions administrateur (règles du pare-feu, arrêt d'un service ou d'un programme qui tient un port du PXE) : le programme se relance lui-même en administrateur pour cette seule action (fenêtre UAC du kit), avec des arguments vérifiés.
- Suppression des règles du pare-feu : un nom de règle porté aussi par un autre programme n'est jamais supprimé.
- Kit Rusty Suite v0.26.0.

## [0.12.0] - 2026-12-10

### Ajouté
- Démarrage réseau (PXE) sous Linux : **service système dédié**, installé au premier « Lancer le PXE » (une seule demande de droits). Il ouvre les ports réservés UDP 67 (DHCP PXE), 69 (TFTP) et 4011, et ouvre ces ports et le port HTTP dans le pare-feu (ufw ou firewalld). Le service continue après la fermeture de la fenêtre et redémarre avec l'ordinateur si « Démarrer automatiquement » est activé. Il se retire dans les options, ce qui referme les ports.
- Windows : les règles du pare-feu du PXE (UDP 67, 69, 4011 et TCP du port HTTP, tous profils réseau) sont créées au lancement si elles manquent ; une règle de blocage laissée par l'invite de Windows est retirée.

### Modifié
- Onglet PXE simplifié : un seul bouton « Lancer le PXE », qui prépare tout ce qu'il faut ; le démarrage automatique, le port HTTP, la carte réseau et le service système sont rangés dans « Options ».

### Corrigé
- Linux : le DHCP PXE et le TFTP ne démarraient pas (ports réservés inaccessibles sans droits), et les ports n'étaient pas ouverts dans le pare-feu.
- Réponses DHCP PXE envoyées sur la carte choisie (et non sur celle de la route par défaut) quand le poste a plusieurs cartes réseau (Windows et Linux).

## [0.11.0] - 2026-12-09

### Ajouté
- **Démarrer avec l'ordinateur** (Paramètres) : le serveur tourne en service (Windows : tâche au démarrage ; Linux : systemd), même sans session ouverte. **Activé par défaut** : au premier lancement du programme installé, le service est installé une fois (la demande de droits d'administration s'affiche ; refusée, le réglage reste désactivé et se change dans les Paramètres).
- **Mises à jour en service** : le serveur sans fenêtre vérifie les mises à jour une minute après le démarrage puis toutes les 6 heures, les installe (empreinte et signature vérifiées) et redémarre sur la nouvelle version (réglage « Rechercher les mises à jour »).

### Modifié
- Une mise à jour trouvée au démarrage ouvre sa fenêtre (le badge seul passait inaperçu).
- Kit Rusty Suite v0.22.0.

## [0.10.1] - 2026-12-09

### Corrigé
- Démarrage réseau (PXE) : choisir une image qui ne démarre pas revenait aussitôt à la liste sans rien dire. L'erreur d'iPXE et son code restent maintenant à l'écran (une touche pour revenir au menu), et le journal de Rusty Share note chaque demande du poste qui démarre (script, noyau, ISO) et chaque refus, pour trouver la cause.

## [0.10.0] - 2026-12-09

### Ajouté
- Démarrage réseau (PXE) : **ports occupés par un autre programme** (UDP 67, 69, 4011, port HTTP du menu) affichés avec le **nom du service Windows** (par exemple « Partage de connexion Internet (ICS) ») ou du programme, et bouton **« Arrêter le service »** / « Fermer le programme » (confirmation, droits d'administration demandés par Windows, puis redémarrage du PXE). Les effets connus sont annoncés avant (ICS : réseau de WSL, Hyper-V et du point d'accès mobile).

### Corrigé
- Port HTTP du PXE déjà pris : le programme qui le tient est cherché en TCP (il l'était en UDP, sans résultat).

## [0.9.1] - 2026-12-06

### Modifié
- Mon compte : l'image de profil s'affiche en grand, se change par **glisser-déposer** ou par un bouton de la charte (la zone change d'aspect quand un fichier est glissé dessus) et se met à jour aussitôt. Cloche : panneau et menu « Tout marquer comme lu » n'apparaissent plus l'un sur l'autre (kit v0.15.1).

## [0.9.0] - 2026-12-05

### Modifié
- Kit Rusty Suite v0.15.0.

### Ajouté
- **Cloche de notifications** dans la barre de l'accueil (pastille rouge, animation de 5 s, tout marquer lu, rouage des réglages, clic droit) : un administrateur change vos droits ou votre mot de passe.
- **Espace compte** (standard des serveurs Rusty Suite) : page « Mon compte » depuis l'accueil (image de profil, e-mail, mot de passe — l'actuel est demandé —, **double authentification** par code temporaire avec code QR, réglages des notifications) ; connexion en deux étapes quand elle est active. Réservé aux comptes (pas aux clés d'accès).

## [0.8.0] - 2026-12-04

### Ajouté
- **Mode service** (standard des serveurs Rusty Suite) : page Serveur, panneau pour installer le partage en service (démarre avec l'ordinateur, sans fenêtre, redémarre seul après une panne), le redémarrer ou le retirer, avec son état (en marche depuis…, adresses). Droits d'administration demandés au système (UAC, `pkexec`). Lancement sans fenêtre : `--serve --data <dossier>`. Quand le service tourne, la fenêtre ne lance pas un second serveur sur le même port.

### Modifié
- Kit Rusty Suite v0.14.0 (mise à jour Linux par le paquet .deb, secrets chiffrés).

### Corrigé
- Linux : le logo du programme s'affiche dans le dock et la barre des tâches (identifiant d'application = lanceur du paquet .deb).

## [0.7.0] - 2026-12-04

### Ajouté
- Vue web : **animation d'ouverture** avec le logo de Rusty Share (logo qui apparaît, nom, fondu), à la première visite de chaque navigateur, comme dans les autres serveurs de la suite ; désactivée si le système demande moins d'animations.

### Modifié
- Kit Rusty Suite v0.11.0 (socle serveur commun `rusty_server`).

## [0.6.1] - 2026-12-03

### Corrigé
- Démarrage réseau : si le port 67 est déjà pris sur toutes les cartes (partage de connexion, Hyper-V, VMware…), écoute sur la carte choisie (Windows) ; l'onglet PXE indique quel programme tient un port occupé (67, 69, 4011 ou HTTP).

## [0.6.0] - 2026-12-03

### Ajouté
- **Démarrage réseau (PXE)** dans l'onglet « ISO / PXE », service séparé du partage de documents (démarré et arrêté à part, option « démarrer à l'ouverture ») : les ordinateurs du réseau démarrent sur les images de la bibliothèque sans clé USB.
  - ProxyDHCP (ports 67 et 4011) : répond seulement aux machines qui démarrent par le réseau, sans attribuer d'adresse — le serveur DHCP existant reste en place ;
  - TFTP (port 69) avec les programmes iPXE officiels (BIOS et UEFI x86-64) intégrés ;
  - menu iPXE construit automatiquement depuis la bibliothèque ;
  - Linux (Ubuntu et dérivées, Debian Live, Fedora/RHEL, Arch, SystemRescue) : noyau et initrd lus directement dans l'ISO avec les bons paramètres ; autres images : ISO entière (sanboot) ;
  - HTTP en clair réservé au réseau local, lecture seule, seulement la bibliothèque ; choix de la carte réseau et du port.

## [0.5.0] - 2026-12-03

### Ajouté
- **Bibliothèque ISO**, séparée des partages de documents (onglet « ISO / PXE ») : son propre dossier racine, sa page web `/iso` (images .iso et .img du dossier et de ses sous-dossiers, taille, date, empreinte SHA-256 calculée en arrière-plan et gardée en cache, fichier `SHA256SUMS`) et son propre accès (comptes, ou toute personne du réseau local si on le règle ; jamais depuis Internet). Seules les images disque sont servies.
- Fenêtre À propos : sceau « signé » et export du journal ; aide clavier F1 (kit Rusty Suite v0.10.0).

### Modifié
- Téléchargements **reprenables** (en-tête Range) : une image ou un gros fichier interrompu repart où il s'était arrêté.
- Mise à jour refusée si l'exécutable téléchargé ne porte pas une signature valide de la suite (kit v0.10.0).

## [0.4.0] - 2026-12-01

### Ajouté
- Clés de licence partagées (CodeMeter, Sentinel/HASP, FlexLM…) : relais chiffré vers le serveur de licences du fabricant, la clé ne parlant qu'à la machine où elle est branchée ; nombre de postes de la licence jamais dépassé.
- File d'attente équitable : attribution automatique au suivant, libération après inactivité, durée maximale de session.
- Page web « Licences » avec le bouton « Monter sur ma machine » (assistant client ouvert par un lien `rusty-share://`, port local relié au tunnel, « Libérer »).
- Supervision : page d'administration `/admin/licenses` et onglet « Licences » de l'application (postes occupés, file, attente moyenne, session moyenne, temps moyen de connexion, bouton « Terminer »).

## [0.3.3] - 2026-11-30

### Modifié
- Recherche des mises à jour à chaque démarrage (et non plus une fois par jour) : une nouvelle version est proposée dès le lancement suivant (kit rusty_kit v0.7.0).

## [0.3.2] - 2026-11-30

### Modifié
- Mise à jour : animation de travail pendant le téléchargement et l'installation, fenêtre maintenue ouverte (kit rusty_kit v0.6.0).

## [0.3.1] - 2026-11-30

### Corrigé
- Kit rusty_kit v0.5.1 : un fichier de réglages illisible est sauvegardé avant d'être remplacé.
- Données préservées à la mise à jour : un `share.toml` (partages, comptes, clés d'accès) illisible n'est plus remplacé par une configuration vide à la prochaine sauvegarde ; chaque section est lue séparément, une copie `share.toml.bak-<date>` est conservée et un avertissement s'affiche. Les réglages du serveur partiels (anciens fichiers) sont complétés par leurs valeurs par défaut.

## [0.3.0] - 2026-11-29

### Ajouté
- Accès depuis l'extérieur (désactivé par défaut) : avertissement de risque, redirection de port UPnP retirée à l'arrêt, consignes de redirection manuelle en cas d'échec, adresse publique (routeur d'abord, service externe optionnel, une fois par activation), guide reverse proxy dans le README.
- Administration web : changer le rôle d'un compte (utilisateur / administrateur), changer un mot de passe, créer un compte avec son rôle ; garde-fous (ni auto-suppression, ni auto-rétrogradation, toujours un administrateur).
- Administration web : créer d'autres partages uniquement à partir d'un dossier déjà partagé depuis le programme de bureau (désigné par son nom, jamais par un chemin) ; seuls ces partages se retirent depuis le web, avec leurs droits.
- Administration web : redémarrer ou arrêter le serveur, avec une étape de confirmation côté serveur ; toutes les actions d'administration sont journalisées.
- Vue web : envoi de fichiers par glisser-déposer depuis l'ordinateur (droit d'écriture, progression, taille maximale réglable, jamais d'écrasement).
- Vue web : bouton « Télécharger » pour l'élément sélectionné ; un dossier est envoyé en archive zip en flux, avec limites de taille et de nombre d'éléments.
- Vue web : déplacement par glisser-déposer d'un élément sur un dossier ou sur le chemin (chemins revérifiés côté serveur).
- Vue web : flèches précédent / suivant, dossier parent, Ctrl+Z pour annuler le dernier déplacement, renommage ou suppression (journal par session).
- Corbeille interne dans le dossier de données : la suppression depuis le web est annulable, restauration depuis la page « Corbeille », purge après N jours (réglable).
- Vue web : aperçu des images, PDF, audio, vidéo (avance rapide), texte et Markdown (rendu puis assaini, mode « Texte brut »), contenu isolé (`sandbox`, `nosniff`).
- Page Serveur : limites de la vue web (envoi, zip, corbeille).
- Paramètres : détection des règles du pare-feu Windows créées pour ce programme et bouton « Retirer la règle du pare-feu » (confirmation administrateur, uniquement les règles de cet exécutable).
- Page Serveur et README : comment retirer le certificat installé sur d'autres appareils.

### Modifié
- Vérification des mises à jour sans l'API GitHub, une fois par 24 h au plus, avec message si la limite est atteinte ; bouton « Vérifier maintenant » dans les Paramètres (rusty_kit v0.5.0).
- Démarrage et arrêt du serveur en tâche de fond : bouton « Démarrage... » / « Arrêt... » avec indicateur, la fenêtre reste réactive.
- Le rôle administrateur est relu dans la configuration à chaque requête : une rétrogradation ou une suppression de compte s'applique aussitôt aux sessions déjà ouvertes.
- Politique de sécurité : `script-src 'self'` (un seul fichier de script servi par le programme, aucun script en ligne) ; l'envoi par formulaire sans JavaScript reste possible.
- La suppression depuis le web met l'élément à la corbeille au lieu de le détruire ; un renommage ne remplace plus un fichier existant.

### Corrigé
- Le statut final (point vert / rouge) du démarrage et de l'arrêt du serveur reste visible 1 s ; le téléchargement affiche un état « lancé ».

## [0.2.0] - 2026-11-29

### Ajouté
- Fenêtre Paramètres (rouage) avec le réglage « Rechercher les mises à jour », enregistré et respecté au démarrage.

### Modifié
- Nouvelle icône de l'application (fenêtre, exécutable Windows, SVG source dans `assets/img/logo-app.svg`).
- Kit rusty_kit passé en v0.4.0.

### Corrigé
- Après une mise à jour, la nouvelle version se relance correctement (rusty_kit v0.4.0).

## [0.1.2] - 2026-11-29

### Corrigé
- Le lien de connexion d'une clé d'accès est affiché en entier à sa création, avec un
  bouton pour le copier ; « Nouveau lien de connexion » crée une nouvelle clé et rend
  l'ancienne inutilisable.
- Après un clic dans le champ « Dossier ou lecteur », le champ « Nom dans l'adresse »
  est de nouveau sélectionnable (rusty_kit v0.3.4).

## [0.1.1] - 2026-11-28

### Ajouté
- Partage de plusieurs dossiers ou lecteurs en une fois (sélection multiple), lecteurs
  détectés à cocher (clés USB, disques externes).
- Partage de fichiers : les fichiers choisis forment un partage en lecture seule sur la
  page web.

## [0.1.0] - 2026-11-28

### Ajouté
- Première version : partage de dossiers et de lecteurs sur le réseau local, page web
  (navigation, téléchargement, envoi, dossiers, renommage, suppression selon les droits)
  et WebDAV pour monter un partage en lecteur réseau.
- Comptes (Argon2id) et clés d'accès (liens secrets), droit par partage, partages en
  lecture seule, page d'administration web pour les administrateurs.
- HTTPS par défaut avec certificat auto-signé (empreinte affichée, export pour les autres
  appareils), désactivable ; nom `<machine>.local` annoncé en mDNS, désactivable.
- Carte réseau dédiée en option : écoute, annonce et certificat limités à la carte choisie.
- Sécurité : chemins vérifiés, fichiers servis en téléchargement, pages sans JavaScript,
  protection CSRF, cookies HttpOnly / SameSite, blocage après essais ratés.
- Interface Rusty Suite (rusty_kit v0.3.1), 7 langues, mise à jour intégrée vérifiée
  (SHA-256) avec retour arrière, instance unique, programme portable.
