# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

### Ajouté
- Paramètres : détection des règles du pare-feu Windows créées pour ce programme et bouton « Retirer la règle du pare-feu » (confirmation administrateur, uniquement les règles de cet exécutable).
- Page Serveur et README : comment retirer le certificat installé sur d'autres appareils.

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
