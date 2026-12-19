//! Essai de bout en bout du vrai serveur (HTTP local) : connexion, droits, navigation,
//! téléchargement, tentatives d'évasion, WebDAV en lecture et en écriture.

use super::Server;
use crate::auth;
use crate::config::{AccessKey, Account, Config, Right, ServerSettings, Share};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, RwLock};

/// Numéro de fixture : chaque test a son port et son dossier (les tests tournent en parallèle).
static NEXT: AtomicU16 = AtomicU16::new(0);

struct Fixture {
    base: String,
    /// Configuration partagée avec le serveur : un test peut changer un réglage en marche.
    cfg: Arc<RwLock<Config>>,
    server: Option<Server>,
    data: std::path::PathBuf,
    key: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(s) = self.server.take() {
            s.stop();
        }
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

fn start() -> Fixture {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let data = std::env::temp_dir().join(format!("rusty_share_e2e_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let docs = data.join("docs");
    let secret = data.join("secret");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(docs.join("a.txt"), b"bonjour").unwrap();
    std::fs::write(docs.join("page.html"), b"<script>alert(1)</script>").unwrap();
    std::fs::write(secret.join("s.txt"), b"secret").unwrap();
    let key = auth::random_token();
    let port = 20000 + (std::process::id() % 20000) as u16 + n;
    let cfg = Config {
        shares: vec![
            Share::folder("docs".into(), docs.clone()),
            Share::folder("secret".into(), secret.clone()),
            Share::collection("lot".into(), vec![docs.join("a.txt"), secret.join("s.txt")]),
        ],
        accounts: vec![
            Account {
                user: "anna".into(),
                password_hash: auth::hash_password("motdepasse-anna").unwrap(),
                admin: false,
                rights: [("docs".to_string(), Right::Read), ("lot".to_string(), Right::ReadWrite)].into(),
            },
            Account {
                user: "chef".into(),
                password_hash: auth::hash_password("motdepasse-chef").unwrap(),
                admin: true,
                rights: Default::default(),
            },
            Account {
                user: "bob".into(),
                password_hash: auth::hash_password("motdepasse-bob").unwrap(),
                admin: false,
                rights: [("docs".to_string(), Right::ReadWrite)].into(),
            },
        ],
        keys: vec![AccessKey { label: "tablette".into(), key_hash: auth::key_hash(&key), key: key.clone(), rights: [("docs".to_string(), Right::ReadWrite)].into() }],
        server: ServerSettings { port, https: false, machine_name: String::new(), lan: false, interface: String::new() },
        web: Default::default(),
        remote: Default::default(),
        licenses: vec![],
        iso: Default::default(),
    };
    let cfg = Arc::new(RwLock::new(cfg));
    let texts = crate::lang::load(&data, "EN_en");
    let server = Server::start(cfg.clone(), data.clone(), texts).expect("démarrage");
    std::thread::sleep(std::time::Duration::from_millis(300));
    Fixture { base: format!("http://127.0.0.1:{port}"), cfg, server: Some(server), data, key }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().redirects(0).build()
}

fn status(r: Result<ureq::Response, ureq::Error>) -> u16 {
    match r {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(code, _)) => code,
        Err(e) => panic!("{e}"),
    }
}

fn login(f: &Fixture, user: &str, password: &str) -> Option<String> {
    let r = agent().post(&format!("{}/login", f.base)).send_form(&[("user", user), ("password", password)]);
    let r = r.ok()?;
    let cookie = r.header("set-cookie")?.split(';').next()?.to_string();
    Some(cookie)
}

fn basic(user: &str, pass: &str) -> String {
    use base64::Engine;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
}

#[test]
fn end_to_end() {
    let f = start();
    let a = agent();

    // Page de connexion, en-têtes de sécurité.
    let r = a.get(&format!("{}/", f.base)).call().unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.header("content-security-policy").unwrap().contains("default-src 'none'"));
    assert!(r.into_string().unwrap().contains("password"));

    // Mauvais mot de passe refusé, bon mot de passe accepté.
    assert!(login(&f, "anna", "faux").is_none());
    let cookie = login(&f, "anna", "motdepasse-anna").expect("connexion");

    // Navigation dans un partage autorisé ; partage non autorisé refusé.
    let page = a.get(&format!("{}/files/docs/", f.base)).set("Cookie", &cookie).call().unwrap().into_string().unwrap();
    assert!(page.contains("a.txt") && page.contains("sub"));
    assert!(!page.contains("Delete"), "lecture seule : pas d'action d'écriture");
    assert_eq!(status(a.get(&format!("{}/files/secret/", f.base)).set("Cookie", &cookie).call()), 403);

    // Téléchargement : toujours en pièce jointe, jamais affiché (pas de HTML exécutable).
    let r = a.get(&format!("{}/files/docs/page.html", f.base)).set("Cookie", &cookie).call().unwrap();
    assert_eq!(r.header("content-type"), Some("application/octet-stream"));
    assert!(r.header("content-disposition").unwrap().starts_with("attachment"));
    let r = a.get(&format!("{}/files/docs/a.txt", f.base)).set("Cookie", &cookie).call().unwrap();
    assert_eq!(r.into_string().unwrap(), "bonjour");

    // Tentatives d'évasion du partage.
    for bad in ["/files/docs/..%2Fsecret%2Fs.txt", "/files/docs/%2E%2E/secret/s.txt", "/files/docs/sub/..%5C..%5Csecret%5Cs.txt"] {
        let code = status(a.get(&format!("{}{bad}", f.base)).set("Cookie", &cookie).call());
        assert!(code == 403 || code == 404, "{bad} -> {code}");
    }

    // Écriture interdite en lecture seule (même avec le bon jeton CSRF il faudrait le droit).
    assert_eq!(status(a.post(&format!("{}/op/docs", f.base)).set("Cookie", &cookie).send_form(&[("csrf", "x"), ("op", "mkdir"), ("name", "n")])), 403);

    // Sans session : redirection vers la connexion.
    assert_eq!(status(a.get(&format!("{}/files/docs/", f.base)).call()), 303);

    // Partage de fichiers : liste, téléchargement des seuls fichiers choisis, pas d'écriture.
    let page = a.get(&format!("{}/files/lot/", f.base)).set("Cookie", &cookie).call().unwrap().into_string().unwrap();
    assert!(page.contains("a.txt") && page.contains("s.txt"));
    let r = a.get(&format!("{}/files/lot/s.txt", f.base)).set("Cookie", &cookie).call().unwrap();
    assert_eq!(r.into_string().unwrap(), "secret");
    assert_eq!(status(a.get(&format!("{}/files/lot/page.html", f.base)).set("Cookie", &cookie).call()), 404);
    assert_eq!(status(a.get(&format!("{}/files/lot/..%2Fdocs%2Fpage.html", f.base)).set("Cookie", &cookie).call()), 404);
    assert_eq!(status(a.request("PROPFIND", &format!("{}/dav/lot/", f.base)).set("Authorization", &basic("anna", "motdepasse-anna")).call()), 404);

    // Lien de clé d'accès : session ouverte.
    let r = a.get(&format!("{}/key/{}", f.base, f.key)).call().unwrap();
    assert_eq!(r.status(), 303);
    assert!(r.header("set-cookie").unwrap().contains("HttpOnly"));
    assert_eq!(status(a.get(&format!("{}/key/mauvaise", f.base)).call()), 401);

    // WebDAV : sans identifiant 401, compte en lecture : PROPFIND oui, PUT non.
    assert_eq!(status(a.request("PROPFIND", &format!("{}/dav/docs/", f.base)).set("Depth", "1").call()), 401);
    let auth_anna = basic("anna", "motdepasse-anna");
    assert_eq!(status(a.request("PROPFIND", &format!("{}/dav/docs/", f.base)).set("Depth", "1").set("Authorization", &auth_anna).call()), 207);
    assert_eq!(status(a.put(&format!("{}/dav/docs/x.txt", f.base)).set("Authorization", &auth_anna).send_string("x")), 403);
    assert_eq!(status(a.request("PROPFIND", &format!("{}/dav/secret/", f.base)).set("Authorization", &auth_anna).call()), 403);

    // Clé en lecture-écriture : PUT accepté, fichier écrit dans le partage.
    let auth_key = basic("key", &f.key);
    let code = status(a.put(&format!("{}/dav/docs/new.txt", f.base)).set("Authorization", &auth_key).send_string("depuis webdav"));
    assert!(code == 201 || code == 204, "PUT -> {code}");
    assert_eq!(std::fs::read_to_string(f.data.join("docs").join("new.txt")).unwrap(), "depuis webdav");
}

// ─── Vue web des fichiers : envoi, déplacement, annulation, corbeille, zip, aperçu ───

/// Réponse (code, corps) quel que soit le résultat HTTP.
fn send(r: Result<ureq::Response, ureq::Error>) -> (u16, String) {
    match r {
        Ok(r) => (r.status(), r.into_string().unwrap_or_default()),
        Err(ureq::Error::Status(code, r)) => (code, r.into_string().unwrap_or_default()),
        Err(e) => panic!("{e}"),
    }
}

/// Jeton CSRF de la session, lu dans la page du dossier (attribut data-csrf).
fn csrf_of(f: &Fixture, cookie: &str, share: &str) -> String {
    let page = agent().get(&format!("{}/files/{share}/", f.base)).set("Cookie", cookie).call().unwrap().into_string().unwrap();
    let rest = page.split("data-csrf=\"").nth(1).expect("jeton CSRF dans la page");
    rest.split('"').next().unwrap().to_string()
}

fn multipart(name: &str, data: &[u8]) -> (String, Vec<u8>) {
    let mut body = format!("--XBOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(b"\r\n--XBOUNDARY--\r\n");
    ("multipart/form-data; boundary=XBOUNDARY".into(), body)
}

fn api_upload(f: &Fixture, cookie: &str, token: Option<&str>, dir: &str, name: &str, data: &[u8]) -> (u16, String) {
    let (ct, body) = multipart(name, data);
    let mut req = agent().post(&format!("{}/api/upload/docs/{dir}", f.base)).set("Cookie", cookie).set("Content-Type", &ct);
    if let Some(t) = token {
        req = req.set("X-CSRF-Token", t);
    }
    send(req.send_bytes(&body))
}

fn api_post(f: &Fixture, cookie: &str, token: Option<&str>, path: &str, form: &[(&str, &str)]) -> (u16, String) {
    let mut req = agent().post(&format!("{}{path}", f.base)).set("Cookie", cookie);
    if let Some(t) = token {
        req = req.set("X-CSRF-Token", t);
    }
    send(req.send_form(form))
}

#[test]
fn web_upload_rights_csrf_and_limits() {
    let f = start();
    let bob = login(&f, "bob", "motdepasse-bob").expect("connexion");
    let anna = login(&f, "anna", "motdepasse-anna").expect("connexion");
    let (tb, ta) = (csrf_of(&f, &bob, "docs"), csrf_of(&f, &anna, "docs"));

    // Page : script externe seulement (aucun script en ligne), CSP stricte, données pour le script.
    let page = agent().get(&format!("{}/files/docs/", f.base)).set("Cookie", &bob).call().unwrap();
    assert!(page.header("content-security-policy").unwrap().contains("script-src 'self'"));
    let html = page.into_string().unwrap();
    assert!(html.contains("src=\"/static/app.js\"") && html.contains("data-write=\"1\"") && html.contains("draggable=\"true\""));
    assert!(!html.replace("<script src=\"/static/app.js\" defer></script>", "").contains("<script"), "aucun script en ligne");
    let js = agent().get(&format!("{}/static/app.js", f.base)).call().unwrap();
    assert!(js.header("content-type").unwrap().starts_with("text/javascript"));
    // Lecture seule : ni zone de dépôt, ni action d'écriture dans la page.
    let ro = agent().get(&format!("{}/files/docs/", f.base)).set("Cookie", &anna).call().unwrap().into_string().unwrap();
    assert!(ro.contains("data-write=\"0\"") && !ro.contains("draggable") && !ro.contains("dropzone") && !ro.contains("act-undo"));

    // Droit d'écriture + jeton CSRF en en-tête obligatoires.
    assert_eq!(api_upload(&f, &bob, None, "", "x.txt", b"x").0, 403, "sans jeton");
    assert_eq!(api_upload(&f, &bob, Some("faux"), "", "x.txt", b"x").0, 403, "mauvais jeton");
    assert_eq!(api_upload(&f, &anna, Some(&ta), "", "x.txt", b"x").0, 403, "lecture seule");
    assert_eq!(status(agent().post(&format!("{}/api/upload/docs/", f.base)).send_bytes(b"x")), 401, "sans session");
    assert!(!f.data.join("docs/x.txt").exists());

    // Envoi réussi, jamais d'écrasement, nom réduit au nom de fichier (pas de remontée de dossier).
    assert_eq!(api_upload(&f, &bob, Some(&tb), "", "neuf.txt", b"un").0, 200);
    assert_eq!(api_upload(&f, &bob, Some(&tb), "", "neuf.txt", b"deux").0, 200);
    assert_eq!(std::fs::read(f.data.join("docs/neuf.txt")).unwrap(), b"un");
    assert_eq!(std::fs::read(f.data.join("docs/neuf (2).txt")).unwrap(), b"deux");
    assert_eq!(api_upload(&f, &bob, Some(&tb), "sub", "../../evil.txt", b"e").0, 200);
    assert!(f.data.join("docs/sub/evil.txt").exists() && !f.data.join("evil.txt").exists());
    // Dossier de destination hors du partage ou inexistant.
    for bad in ["..%2Fsecret", "sub/../../secret", "absent"] {
        let code = api_upload(&f, &bob, Some(&tb), bad, "p.txt", b"p").0;
        assert!(code == 403 || code == 404, "{bad} -> {code}");
    }
    assert!(!f.data.join("secret/p.txt").exists());

    // Limite de taille réglable : 1 Mo, un fichier de 1,5 Mo est refusé et ne laisse rien.
    f.cfg.write().unwrap().web.max_upload_mb = 1;
    let (code, body) = api_upload(&f, &bob, Some(&tb), "", "gros.bin", &vec![7u8; 1_500_000]);
    assert_eq!(code, 413, "{body}");
    assert!(!f.data.join("docs/gros.bin").exists());
    let leftovers: Vec<_> = std::fs::read_dir(f.data.join("docs")).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".rspart")).collect();
    assert!(leftovers.is_empty(), "fichier provisoire laissé");
    assert_eq!(api_upload(&f, &bob, Some(&tb), "", "petit.bin", &vec![7u8; 1000]).0, 200);
}

#[test]
fn web_move_undo_and_trash() {
    let f = start();
    let bob = login(&f, "bob", "motdepasse-bob").expect("connexion");
    let anna = login(&f, "anna", "motdepasse-anna").expect("connexion");
    let (tb, ta) = (csrf_of(&f, &bob, "docs"), csrf_of(&f, &anna, "docs"));
    let docs = f.data.join("docs");

    // Déplacement : droits, CSRF et chemins vérifiés côté serveur.
    assert_eq!(api_post(&f, &anna, Some(&ta), "/api/move/docs", &[("from", "a.txt"), ("to", "sub")]).0, 403, "lecture seule");
    assert_eq!(api_post(&f, &bob, None, "/api/move/docs", &[("from", "a.txt"), ("to", "sub")]).0, 403, "sans CSRF");
    for (from, to) in [("a.txt", "../secret"), ("../secret/s.txt", "sub"), ("a.txt", "sub/../../secret"), ("a.txt", "C:/Windows"), ("a.txt", "..%2Fsecret")] {
        let code = api_post(&f, &bob, Some(&tb), "/api/move/docs", &[("from", from), ("to", to)]).0;
        assert!(code == 403 || code == 404, "{from} -> {to} : {code}");
    }
    assert!(docs.join("a.txt").exists() && f.data.join("secret/s.txt").exists());
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/move/docs", &[("from", "sub"), ("to", "sub")]).0, 400, "dossier dans lui-même");
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/move/docs", &[("from", "a.txt"), ("to", "")]).0, 400, "déjà là");
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/move/docs", &[("from", ""), ("to", "sub")]).0, 400, "racine");

    let (code, body) = api_post(&f, &bob, Some(&tb), "/api/move/docs", &[("from", "a.txt"), ("to", "sub")]);
    assert_eq!(code, 200, "{body}");
    assert!(!docs.join("a.txt").exists() && docs.join("sub/a.txt").exists());
    std::fs::write(docs.join("a.txt"), b"autre").unwrap();
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/move/docs", &[("from", "a.txt"), ("to", "sub")]).0, 409, "pas d'écrasement");

    // Annulation (Ctrl+Z) : dernier déplacement, pas d'annulation entre sessions.
    assert_eq!(api_post(&f, &anna, Some(&ta), "/api/undo", &[]).0, 404, "journal d'une autre session");
    std::fs::remove_file(docs.join("a.txt")).unwrap();
    assert_eq!(api_post(&f, &bob, None, "/api/undo", &[]).0, 403, "annulation sans CSRF");
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/undo", &[]).0, 200);
    assert!(docs.join("a.txt").exists() && !docs.join("sub/a.txt").exists());
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/undo", &[]).0, 404, "plus rien à annuler");

    // Renommage par formulaire : annulable aussi.
    let post = |path: &str, op: &str, name: &str| status(agent().post(&format!("{}{path}", f.base)).set("Cookie", &bob).send_form(&[("csrf", &tb), ("op", op), ("name", name)]));
    assert_eq!(post("/op/docs/a.txt", "rename", "b.txt"), 303);
    assert!(docs.join("b.txt").exists() && !docs.join("a.txt").exists());
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/undo", &[]).0, 200);
    assert!(docs.join("a.txt").exists());

    // Suppression = corbeille interne, jamais destruction ; Ctrl+Z la restaure.
    assert_eq!(post("/op/docs/a.txt", "delete", ""), 303);
    assert!(!docs.join("a.txt").exists());
    assert_eq!(std::fs::read_dir(f.data.join("trash")).unwrap().count(), 1);
    assert_eq!(api_post(&f, &bob, Some(&tb), "/api/undo", &[]).0, 200);
    assert_eq!(std::fs::read(docs.join("a.txt")).unwrap(), b"bonjour");
    assert_eq!(std::fs::read_dir(f.data.join("trash")).unwrap().count(), 0);

    // Dossier supprimé avec son contenu, puis restauré depuis la page de corbeille (autre session).
    std::fs::write(docs.join("sub/c.txt"), b"c").unwrap();
    assert_eq!(post("/op/docs/sub", "delete", ""), 303);
    assert!(!docs.join("sub").exists());
    let bob2 = login(&f, "bob", "motdepasse-bob").expect("connexion");
    let page = agent().get(&format!("{}/trash/docs", f.base)).set("Cookie", &bob2).call().unwrap().into_string().unwrap();
    assert!(page.contains("sub"), "{page}");
    let id = page.split("name=\"id\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let t2 = csrf_of(&f, &bob2, "docs");
    assert_eq!(status(agent().post(&format!("{}/trash/docs", f.base)).set("Cookie", &bob2).send_form(&[("csrf", "faux"), ("id", &id)])), 403, "CSRF");
    assert_eq!(status(agent().post(&format!("{}/trash/docs", f.base)).set("Cookie", &bob2).send_form(&[("csrf", &t2), ("id", "../x")])), 403, "identifiant invalide");
    assert_eq!(status(agent().post(&format!("{}/trash/docs", f.base)).set("Cookie", &bob2).send_form(&[("csrf", &t2), ("id", &id)])), 303);
    assert_eq!(std::fs::read(docs.join("sub/c.txt")).unwrap(), b"c");
    // Lecture seule : pas de corbeille.
    assert_eq!(status(agent().get(&format!("{}/trash/docs", f.base)).set("Cookie", &anna).call()), 403);
}

#[test]
fn web_zip_download_and_limits() {
    let f = start();
    let anna = login(&f, "anna", "motdepasse-anna").expect("connexion");
    std::fs::write(f.data.join("docs/sub/c.txt"), b"contenu").unwrap();
    // Lecture seule suffit pour télécharger un dossier.
    let r = agent().get(&format!("{}/zip/docs/", f.base)).set("Cookie", &anna).call().unwrap();
    assert_eq!(r.header("content-type"), Some("application/zip"));
    assert!(r.header("content-disposition").unwrap().starts_with("attachment"));
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut r.into_reader(), &mut bytes).unwrap();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let names: Vec<String> = (0..archive.len()).map(|i| archive.by_index(i).unwrap().name().unwrap().into_owned()).collect();
    assert!(names.iter().any(|n| n.ends_with("a.txt")) && names.iter().any(|n| n.ends_with("sub/c.txt")), "{names:?}");
    // Sous-dossier ; partage non autorisé, sans session, dossier inexistant, évasion.
    assert_eq!(status(agent().get(&format!("{}/zip/docs/sub", f.base)).set("Cookie", &anna).call()), 200);
    assert_eq!(status(agent().get(&format!("{}/zip/secret/", f.base)).set("Cookie", &anna).call()), 403);
    assert_eq!(status(agent().get(&format!("{}/zip/docs/", f.base)).call()), 303);
    assert_eq!(status(agent().get(&format!("{}/zip/docs/absent", f.base)).set("Cookie", &anna).call()), 404);
    for bad in ["/zip/docs/..%2Fsecret", "/zip/docs/%2E%2E/secret"] {
        let code = status(agent().get(&format!("{}{bad}", f.base)).set("Cookie", &anna).call());
        assert!(code == 403 || code == 404, "{bad} -> {code}");
    }
    // Un fichier n'est pas une archive.
    assert_eq!(status(agent().get(&format!("{}/zip/docs/a.txt", f.base)).set("Cookie", &anna).call()), 404);
    // Limites : refus clair (413) avant tout envoi.
    f.cfg.write().unwrap().web.zip_max_entries = 2;
    assert_eq!(status(agent().get(&format!("{}/zip/docs/", f.base)).set("Cookie", &anna).call()), 413);
    f.cfg.write().unwrap().web.zip_max_entries = 0;
    std::fs::write(f.data.join("docs/gros.bin"), vec![1u8; 1_200_000]).unwrap();
    f.cfg.write().unwrap().web.zip_max_mb = 1;
    assert_eq!(status(agent().get(&format!("{}/zip/docs/", f.base)).set("Cookie", &anna).call()), 413);
}

#[test]
fn web_preview_is_safe() {
    let f = start();
    let anna = login(&f, "anna", "motdepasse-anna").expect("connexion");
    let docs = f.data.join("docs");
    std::fs::write(docs.join("notes.md"), "# Titre\n\n**gras**\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(2)>\n\n[mal](javascript:alert(3))").unwrap();
    std::fs::write(docs.join("img.png"), [0x89, b'P', b'N', b'G', 0, 0, 0, 0]).unwrap();
    std::fs::write(docs.join("film.mp4"), vec![0u8; 1000]).unwrap();
    std::fs::write(docs.join("setup.exe"), b"MZ").unwrap();
    let get = |path: &str| agent().get(&format!("{}{path}", f.base)).set("Cookie", &anna);

    // Texte : affiché échappé dans notre page, jamais interprété.
    let page = get("/view/docs/page.html").call().unwrap().into_string().unwrap();
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !page.contains("<script>alert"));
    // Markdown : rendu puis assaini ; mode « texte brut » disponible.
    let md = get("/view/docs/notes.md").call().unwrap().into_string().unwrap();
    assert!(md.contains("<h1>Titre</h1>") && md.contains("<strong>gras</strong>"), "{md}");
    for bad in ["<script>alert", "onerror", "javascript:"] {
        assert!(!md.contains(bad), "{bad} dans la page rendue");
    }
    assert!(md.contains("mode=raw"));
    let raw_md = get("/view/docs/notes.md?mode=raw").call().unwrap().into_string().unwrap();
    assert!(raw_md.contains("&lt;script&gt;alert(1)") && raw_md.contains("# Titre"));
    // Médias : éléments pointant vers /raw/ (jamais de contenu actif dans la page).
    assert!(get("/view/docs/img.png").call().unwrap().into_string().unwrap().contains("<img class=\"pv\" src=\"/raw/docs/img%2Epng\""));
    assert!(get("/view/docs/film.mp4").call().unwrap().into_string().unwrap().contains("<video"));
    // Format sans aperçu : renvoi vers le téléchargement ; dossiers : renvoi vers la liste.
    assert_eq!(status(get("/view/docs/setup.exe").call()), 303);
    assert_eq!(status(get("/raw/docs/setup.exe").call()), 404);
    assert_eq!(status(get("/view/docs/sub").call()), 303);

    // Route brute : type fixé par le serveur, sandbox, nosniff, jamais de HTML exécutable.
    let r = get("/raw/docs/page.html").call().unwrap();
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert!(r.header("content-security-policy").unwrap().contains("sandbox"));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.header("x-frame-options"), Some("SAMEORIGIN"));
    let r = get("/raw/docs/img.png").call().unwrap();
    assert_eq!(r.header("content-type"), Some("image/png"));
    assert!(r.header("content-security-policy").unwrap().contains("sandbox"));
    // Plage d'octets (avance rapide audio / vidéo).
    let r = get("/raw/docs/film.mp4").set("Range", "bytes=10-19").call().unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.header("content-range"), Some("bytes 10-19/1000"));
    assert_eq!(status(get("/raw/docs/film.mp4").set("Range", "bytes=5000-").call()), 416);
    // Droits et évasions identiques au téléchargement.
    assert_eq!(status(get("/view/secret/s.txt").call()), 403);
    assert_eq!(status(agent().get(&format!("{}/raw/docs/a.txt", f.base)).call()), 303);
    for bad in ["/raw/docs/..%2Fsecret%2Fs.txt", "/view/docs/%2E%2E/secret/s.txt"] {
        let code = status(get(bad).call());
        assert!(code == 403 || code == 404, "{bad} -> {code}");
    }
    // Le téléchargement normal reste une pièce jointe.
    assert!(get("/files/docs/page.html").call().unwrap().header("content-disposition").unwrap().starts_with("attachment"));
}

// ─── Administration web ───────────────────────────────────────────────────────

/// Jeton CSRF d'une session d'administration (lu dans la page /admin).
fn admin_csrf(f: &Fixture, cookie: &str) -> String {
    let page = agent().get(&format!("{}/admin", f.base)).set("Cookie", cookie).call().unwrap().into_string().unwrap();
    page.split("name=\"csrf\" value=\"").nth(1).expect("jeton CSRF dans /admin").split('"').next().unwrap().to_string()
}

fn admin_post(f: &Fixture, cookie: &str, path: &str, form: &[(&str, &str)]) -> (u16, Option<String>) {
    match agent().post(&format!("{}{path}", f.base)).set("Cookie", cookie).send_form(form) {
        Ok(r) => (r.status(), r.header("location").map(str::to_string)),
        Err(ureq::Error::Status(code, r)) => (code, r.header("location").map(str::to_string)),
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn web_admin_requires_the_admin_role_and_csrf() {
    let f = start();
    let chef = login(&f, "chef", "motdepasse-chef").expect("connexion");
    let anna = login(&f, "anna", "motdepasse-anna").expect("connexion");
    let token = admin_csrf(&f, &chef);

    // Sans session : connexion ; compte ordinaire : refusé, même avec un jeton valide ; clé : refusée.
    assert_eq!(status(agent().get(&format!("{}/admin", f.base)).call()), 303);
    assert_eq!(status(agent().get(&format!("{}/admin", f.base)).set("Cookie", &anna).call()), 403);
    let key_cookie = agent().get(&format!("{}/key/{}", f.base, f.key)).call().unwrap().header("set-cookie").unwrap().split(';').next().unwrap().to_string();
    assert_eq!(status(agent().get(&format!("{}/admin", f.base)).set("Cookie", &key_cookie).call()), 403);
    for (cookie, path, form) in [
        (&anna, "/admin", vec![("csrf", token.as_str()), ("kind", "account"), ("action", "add"), ("id", "pirate"), ("password", "un-bon-mot-de-passe")]),
        (&key_cookie, "/admin", vec![("csrf", token.as_str()), ("kind", "share"), ("action", "create"), ("source", "docs"), ("id", "x")]),
        (&anna, "/admin/server", vec![("csrf", token.as_str()), ("action", "stop"), ("confirmed", "1")]),
    ] {
        assert_eq!(admin_post(&f, cookie, path, &form).0, 403, "{path}");
    }
    assert!(f.cfg.read().unwrap().accounts.iter().all(|a| a.user != "pirate") && f.cfg.read().unwrap().share("x").is_none());
    assert_eq!(f.server.as_ref().unwrap().take_request(), None);

    // CSRF obligatoire pour un administrateur aussi.
    for bad in [None, Some("faux")] {
        let mut form = vec![("kind", "account"), ("action", "add"), ("id", "pirate"), ("password", "un-bon-mot-de-passe")];
        if let Some(b) = bad {
            form.push(("csrf", b));
        }
        assert_eq!(admin_post(&f, &chef, "/admin", &form).0, 403, "csrf {bad:?}");
    }
    assert!(f.cfg.read().unwrap().accounts.iter().all(|a| a.user != "pirate"));
    assert_eq!(admin_post(&f, &chef, "/admin/server", &[("csrf", "faux"), ("action", "restart"), ("confirmed", "1")]).0, 403);
    assert_eq!(f.server.as_ref().unwrap().take_request(), None);
}

#[test]
fn web_admin_manages_accounts_roles_and_shares() {
    let f = start();
    let chef = login(&f, "chef", "motdepasse-chef").expect("connexion");
    let token = admin_csrf(&f, &chef);
    let post = |form: &[(&str, &str)]| {
        let mut all = vec![("csrf", token.as_str())];
        all.extend_from_slice(form);
        admin_post(&f, &chef, "/admin", &all)
    };

    // La page n'expose jamais de chemin du disque.
    let page = agent().get(&format!("{}/admin", f.base)).set("Cookie", &chef).call().unwrap().into_string().unwrap();
    assert!(page.contains("docs") && !page.contains(&f.data.display().to_string()) && !page.contains("rusty_share_e2e"));

    // Nouveau compte (rôle administrateur) : il peut se connecter et administrer.
    let (code, loc) = post(&[("kind", "account"), ("action", "add"), ("id", "chef2"), ("password", "un-bon-mot-de-passe"), ("role", "admin")]);
    assert_eq!((code, loc.as_deref()), (303, Some("/admin?m=ok")));
    let chef2 = login(&f, "chef2", "un-bon-mot-de-passe").expect("connexion chef2");
    assert_eq!(status(agent().get(&format!("{}/admin", f.base)).set("Cookie", &chef2).call()), 200);
    // Doublon, mot de passe trop court : refus expliqué.
    assert_eq!(post(&[("kind", "account"), ("action", "add"), ("id", "chef2"), ("password", "un-bon-mot-de-passe")]).1.as_deref(), Some("/admin?m=exists"));
    assert_eq!(post(&[("kind", "account"), ("action", "add"), ("id", "zoe"), ("password", "court")]).1.as_deref(), Some("/admin?m=password"));

    // Rétrogradation : s'applique tout de suite, même à une session déjà ouverte.
    let (code, loc) = post(&[("kind", "account"), ("action", "save"), ("id", "chef2"), ("role", "user"), ("r:docs", "Read")]);
    assert_eq!((code, loc.as_deref()), (303, Some("/admin?m=ok")));
    assert_eq!(status(agent().get(&format!("{}/admin", f.base)).set("Cookie", &chef2).call()), 403, "ancienne session d'administrateur");
    assert_eq!(admin_post(&f, &chef2, "/admin", &[("csrf", token.as_str()), ("kind", "account"), ("action", "remove"), ("id", "chef")]).0, 403);
    assert!(f.cfg.read().unwrap().accounts.iter().any(|a| a.user == "chef"));
    // Garde-fous : ni auto-suppression ni auto-rétrogradation.
    assert_eq!(post(&[("kind", "account"), ("action", "remove"), ("id", "chef")]).1.as_deref(), Some("/admin?m=own"));
    assert_eq!(post(&[("kind", "account"), ("action", "save"), ("id", "chef"), ("role", "user")]).1.as_deref(), Some("/admin?m=own"));
    assert!(f.cfg.read().unwrap().accounts.iter().any(|a| a.user == "chef" && a.admin));

    // Droits par partage : un compte supprimé ne se connecte plus.
    assert_eq!(post(&[("kind", "account"), ("action", "remove"), ("id", "chef2")]).1.as_deref(), Some("/admin?m=ok"));
    assert!(login(&f, "chef2", "un-bon-mot-de-passe").is_none());

    // Partages : seulement à partir d'un dossier déjà partagé (par son nom), jamais un chemin.
    let outside = f.data.join("secret").display().to_string();
    for (source, extra) in [(outside.as_str(), ""), ("../secret", ""), ("secret-inconnu", ""), ("lot", "")] {
        let (_, loc) = post(&[("kind", "share"), ("action", "create"), ("source", source), ("id", &format!("pirate{extra}"))]);
        assert_eq!(loc.as_deref(), Some("/admin?m=invalid"), "{source}");
    }
    assert!(f.cfg.read().unwrap().share("pirate").is_none());
    let (_, loc) = post(&[("kind", "share"), ("action", "create"), ("source", "docs"), ("id", "docs-lecture"), ("read_only", "1"), ("path", outside.as_str())]);
    assert_eq!(loc.as_deref(), Some("/admin?m=ok"));
    {
        let cfg = f.cfg.read().unwrap();
        let s = cfg.share("docs-lecture").unwrap();
        assert_eq!(s.path, f.data.join("docs"), "le champ path du formulaire est ignoré");
        assert!(s.read_only && s.via_web);
    }
    // Personne n'y a accès avant que les droits soient réglés ; ensuite bob y lit sans écrire.
    let bob = login(&f, "bob", "motdepasse-bob").expect("connexion");
    assert_eq!(status(agent().get(&format!("{}/files/docs-lecture/", f.base)).set("Cookie", &bob).call()), 403);
    assert_eq!(post(&[("kind", "account"), ("action", "save"), ("id", "bob"), ("role", "user"), ("r:docs", "ReadWrite"), ("r:docs-lecture", "ReadWrite")]).1.as_deref(), Some("/admin?m=ok"));
    let ro = agent().get(&format!("{}/files/docs-lecture/", f.base)).set("Cookie", &bob).call().unwrap().into_string().unwrap();
    assert!(ro.contains("a.txt") && ro.contains("data-write=\"0\""), "partage en lecture seule");
    // Un partage du bureau ne se retire pas depuis le web ; celui créé ici, oui (droits compris).
    assert_eq!(post(&[("kind", "share"), ("action", "remove"), ("id", "docs")]).1.as_deref(), Some("/admin?m=invalid"));
    assert_eq!(post(&[("kind", "share"), ("action", "remove"), ("id", "docs-lecture")]).1.as_deref(), Some("/admin?m=ok"));
    let cfg = f.cfg.read().unwrap();
    assert!(cfg.share("docs-lecture").is_none() && cfg.share("docs").is_some());
    assert!(cfg.accounts.iter().all(|a| !a.rights.contains_key("docs-lecture")));
    // La configuration est enregistrée sur le disque.
    assert!(Config::load(&f.data).accounts.iter().any(|a| a.user == "bob"));
}

#[test]
fn web_admin_server_control_needs_confirmation() {
    let f = start();
    let chef = login(&f, "chef", "motdepasse-chef").expect("connexion");
    let token = admin_csrf(&f, &chef);
    let server = f.server.as_ref().unwrap();

    // Première étape : page de confirmation, rien n'est demandé.
    for action in ["restart", "stop"] {
        let r = agent().post(&format!("{}/admin/server", f.base)).set("Cookie", &chef).send_form(&[("csrf", &token), ("action", action)]).unwrap();
        let page = r.into_string().unwrap();
        assert!(page.contains("name=\"confirmed\"") && page.contains(action), "{page}");
        assert_eq!(server.take_request(), None, "{action} sans confirmation");
    }
    // Action inconnue ou confirmation sans jeton : refusé.
    assert_eq!(admin_post(&f, &chef, "/admin/server", &[("csrf", &token), ("action", "format"), ("confirmed", "1")]).0, 403);
    assert_eq!(admin_post(&f, &chef, "/admin/server", &[("action", "stop"), ("confirmed", "1")]).0, 403);
    assert_eq!(server.take_request(), None);
    // Deuxième étape : la demande est déposée pour l'application.
    let r = agent().post(&format!("{}/admin/server", f.base)).set("Cookie", &chef).send_form(&[("csrf", &token), ("action", "restart"), ("confirmed", "1")]).unwrap();
    assert!(r.into_string().unwrap().contains("refresh"));
    assert_eq!(server.take_request(), Some(super::ControlRequest::Restart));
    admin_post(&f, &chef, "/admin/server", &[("csrf", &token), ("action", "stop"), ("confirmed", "1")]);
    assert_eq!(server.take_request(), Some(super::ControlRequest::Stop));
    assert_eq!(server.take_request(), None);
}

#[test]
fn web_login_is_rate_limited() {
    let f = start();
    for _ in 0..crate::auth::MAX_FAILURES {
        assert!(login(&f, "anna", "mauvais").is_none());
    }
    // Adresse bloquée : même le bon mot de passe est refusé (429), et la clé aussi.
    assert_eq!(status(agent().post(&format!("{}/login", f.base)).send_form(&[("user", "anna"), ("password", "motdepasse-anna")])), 429);
    assert_eq!(status(agent().get(&format!("{}/key/{}", f.base, f.key)).call()), 429);
}

/// Relais de licences de bout en bout : serveur de licences factice (écho), poste attribué
/// (tunnel ouvert, octets relayés), deuxième demande en file (tunnel refusé), page
/// d'administration réservée aux administrateurs, « Terminer » qui coupe la session.
#[test]
fn license_relay_end_to_end() {
    use crate::licenses::{self, License, MountState, Vendor};
    use std::io::{Read, Write};
    let f = start();
    // Serveur de licences factice : renvoie ce qu'il reçoit.
    let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in echo.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                while let Ok(n) = c.read(&mut buf) {
                    if n == 0 || c.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let name = format!("cad-{}", f.base.rsplit(':').next().unwrap());
    let mut lic = License::new(name.clone(), Vendor::Other);
    lic.port = echo_port;
    lic.accounts.insert("anna".into());
    lic.accounts.insert("bob".into());
    f.cfg.write().unwrap().licenses.push(lic.clone());
    let now = std::time::Instant::now();
    let (id_a, tok_a) = f.server.as_ref().unwrap().licenses.request(&lic, "anna", "pc1", auth::random_token(), now);
    let (_, tok_b) = f.server.as_ref().unwrap().licenses.request(&lic, "bob", "pc2", auth::random_token(), now);
    assert_eq!(f.server.as_ref().unwrap().licenses.state(&tok_b).unwrap().1, MountState::Queued { position: 1 });

    let addr = f.base.trim_start_matches("http://").to_string();
    let open = |token: &str| -> (u16, std::net::TcpStream) {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        write!(s, "GET /licenses/tunnel/{token} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: rusty-license\r\n\r\n").unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap() == 1 {
            head.push(b[0]);
        }
        let code = String::from_utf8_lossy(&head).split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, s)
    };
    let (code, mut t) = open(&tok_a);
    assert_eq!(code, 101, "poste attribué : tunnel ouvert");
    t.write_all(b"licence?").unwrap();
    let mut got = [0u8; 8];
    t.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"licence?", "octets relayés jusqu'au serveur de licences");
    assert_eq!(open(&tok_b).0, 423, "en file d'attente : pas de tunnel");
    assert_eq!(open("jeton-inconnu").0, 423);

    // Page d'administration de la file : refusée à un utilisateur, ouverte à l'administrateur.
    let anna = login(&f, "anna", "motdepasse-anna").unwrap();
    assert_eq!(status(agent().get(&format!("{}/admin/licenses", f.base)).set("cookie", &anna).call()), 403);
    let chef = login(&f, "chef", "motdepasse-chef").unwrap();
    let page = agent().get(&format!("{}/admin/licenses", f.base)).set("cookie", &chef).call().unwrap().into_string().unwrap();
    assert!(page.contains(&name) && page.contains("anna") && page.contains("bob"), "{}", &page[page.len().saturating_sub(1500)..]);
    // Page de l'utilisateur : sa licence et son état.
    let mine = agent().get(&format!("{}/licenses", f.base)).set("cookie", &anna).call().unwrap().into_string().unwrap();
    assert!(mine.contains(&name));

    // « Terminer » : la session d'Anna est coupée, Bob obtient le poste.
    let list = f.cfg.read().unwrap().licenses.clone();
    assert!(f.server.as_ref().unwrap().licenses.end(id_a, licenses::EndReason::Killed, &list, std::time::Instant::now()));
    assert_eq!(f.server.as_ref().unwrap().licenses.state(&tok_b).unwrap().1, MountState::Active);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let mut rest = Vec::new();
    let _ = t.read_to_end(&mut rest);
    assert!(rest.is_empty(), "connexion coupée après « Terminer »");
    let state: serde_json::Value = agent().get(&format!("{}/licenses/state/{tok_a}", f.base)).call().unwrap().into_json().unwrap();
    assert_eq!(state["state"], "ended");
    assert_eq!(state["reason"], "killed");
    assert_eq!(status(agent().post(&format!("{}/licenses/release/{tok_b}", f.base)).call()), 204);
}

#[test]
fn iso_library_is_separate_from_shares_with_sums_and_resumable_downloads() {
    let f = start();
    // Dossier propre à la bibliothèque, hors des partages de documents.
    let iso = f.data.join("images");
    std::fs::create_dir_all(iso.join("sub")).unwrap();
    std::fs::write(iso.join("sub/test.iso"), b"abc").unwrap();
    std::fs::write(iso.join("notes.txt"), b"pas une image").unwrap();
    let get = |path: &str, cookie: Option<&str>| {
        let mut r = agent().get(&format!("{}{path}", f.base));
        if let Some(c) = cookie {
            r = r.set("Cookie", c);
        }
        r.call()
    };
    // Désactivée : rien sous /iso.
    let cookie = login(&f, "anna", "motdepasse-anna").unwrap();
    assert_eq!(status(get("/iso", Some(&cookie))), 404);
    {
        let mut c = f.cfg.write().unwrap();
        c.iso.enabled = true;
        c.iso.root = iso.clone();
    }
    // Accueil : bloc à part ; la bibliothèque n'est pas un partage.
    let home = get("/", Some(&cookie)).unwrap().into_string().unwrap();
    assert!(home.contains("href=\"/iso\""), "{home}");
    assert!(!home.contains("/files/images"));
    let page = get("/iso", Some(&cookie)).unwrap().into_string().unwrap();
    assert!(page.contains("test.iso") && page.contains(">sub<") && page.contains("3 B") && !page.contains("notes.txt"), "{page}");
    // Empreinte calculée en arrière-plan, puis dans SHA256SUMS et sur la page.
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let mut sums = String::new();
    for _ in 0..100 {
        sums = get("/iso/SHA256SUMS", Some(&cookie)).unwrap().into_string().unwrap();
        if !sums.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(sums, format!("{abc}  sub/test.iso\n"));
    assert!(get("/iso", Some(&cookie)).unwrap().into_string().unwrap().contains(abc));
    // Téléchargement reprenable.
    let r = agent().get(&format!("{}/iso/file/sub/test.iso", f.base)).set("Cookie", &cookie).set("Range", "bytes=1-").call().unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.header("content-range"), Some("bytes 1-2/3"));
    assert_eq!(r.into_string().unwrap(), "bc");
    // Seules les images sont servies ; pas d'évasion du dossier.
    assert_eq!(status(get("/iso/file/notes.txt", Some(&cookie))), 404);
    assert_eq!(status(get("/iso/file/..%2Fdocs%2Fa.txt", Some(&cookie))), 404);
    // Sans compte : redirigé vers la connexion, sauf accès libre réglé (ici 127.0.0.1, adresse locale).
    assert_eq!(status(get("/iso", None)), 303);
    f.cfg.write().unwrap().iso.open_lan = true;
    assert_eq!(status(get("/iso", None)), 200);
    assert_eq!(get("/iso/file/sub/test.iso", None).unwrap().into_string().unwrap(), "abc");
    // L'accès libre ne touche pas aux partages de documents.
    assert_ne!(status(get("/files/docs/a.txt", None)), 200);
}

#[test]
fn only_private_addresses_are_local() {
    use super::web::is_local;
    for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.20", "169.254.3.4", "::1", "fd00::5", "fe80::1", "::ffff:192.168.1.2"] {
        assert!(is_local(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["8.8.8.8", "172.32.0.1", "2001:db8::1", "::ffff:8.8.8.8"] {
        assert!(!is_local(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn opening_animation_once_per_browser_with_the_logo() {
    let f = start();
    // Première visite : animation (logo de Rusty Share) et cookie qui s'en souvient.
    let first = agent().get(&format!("{}/", f.base)).call().unwrap();
    let cookie = first.header("set-cookie").expect("cookie de l'animation").split(';').next().unwrap().to_string();
    let html = first.into_string().unwrap();
    assert!(html.contains("class=\"rs-splash\"") && html.contains("/static/logo.svg") && html.contains("prefers-reduced-motion"), "{html}");
    assert!(!html.contains("<script>"), "aucun script en ligne");
    // Le logo est servi par le serveur.
    let logo = agent().get(&format!("{}/static/logo.svg", f.base)).call().unwrap();
    assert!(logo.header("content-type").unwrap().starts_with("image/svg+xml"));
    assert!(logo.into_string().unwrap().contains("<svg"));
    // Visite suivante : plus d'animation.
    let again = agent().get(&format!("{}/", f.base)).set("Cookie", &cookie).call().unwrap();
    assert!(again.header("set-cookie").is_none());
    assert!(!again.into_string().unwrap().contains("rs-splash"));
}

/// Jeton CSRF lu dans la page d'accueil (balise de la cloche).
fn home_csrf(f: &Fixture, cookie: &str) -> String {
    let page = agent().get(&format!("{}/", f.base)).set("Cookie", cookie).call().unwrap().into_string().unwrap();
    page.split("name=\"csrf\" content=\"").nth(1).expect("cloche dans l'accueil").split('"').next().unwrap().to_string()
}

#[test]
fn account_space_two_factor_and_notifications() {
    let f = start();
    let a = agent();
    let anna = login(&f, "anna", "motdepasse-anna").unwrap();
    let home = a.get(&format!("{}/", f.base)).set("Cookie", &anna).call().unwrap().into_string().unwrap();
    assert!(home.contains("rs-bell") && home.contains("href=\"/account\"") && home.contains("/static/bell.js"));
    let csrf = home_csrf(&f, &anna);
    let loc = |r: Result<ureq::Response, ureq::Error>| r.ok().and_then(|r| r.header("location").map(str::to_string)).unwrap_or_default();
    // E-mail et mot de passe (l'actuel est exigé).
    assert_eq!(loc(a.post(&format!("{}/account", f.base)).set("Cookie", &anna).send_form(&[("csrf", &csrf), ("op", "email"), ("email", "anna@exemple.ch")])), "/account?ok=1");
    assert_eq!(loc(a.post(&format!("{}/account", f.base)).set("Cookie", &anna).send_form(&[("csrf", &csrf), ("op", "password"), ("current", "faux"), ("password", "nouveau-mot-de-passe")])), "/account?err=password_current");
    // Double authentification, puis connexion en deux étapes.
    let secret = rusty_server::totp::new_secret();
    let page = a.get(&format!("{}/account?setup={secret}", f.base)).set("Cookie", &anna).call().unwrap().into_string().unwrap();
    assert!(page.contains("<svg"));
    let raw = rusty_server::totp::base32_decode(&secret).unwrap();
    let now = rusty_server::totp::now();
    let code = format!("{:06}", rusty_server::totp::hotp(&raw, rusty_server::totp::step_at(now)));
    assert_eq!(loc(a.post(&format!("{}/account", f.base)).set("Cookie", &anna).send_form(&[("csrf", &csrf), ("op", "totp_on"), ("secret", &secret), ("code", &code)])), "/account?ok=1");
    let r = a.post(&format!("{}/login", f.base)).send_form(&[("user", "anna"), ("password", "motdepasse-anna")]).unwrap();
    assert!(r.header("set-cookie").is_none(), "pas de session avant le code");
    let body = r.into_string().unwrap();
    let token = body.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    assert_eq!(status(a.post(&format!("{}/login/code", f.base)).send_form(&[("token", &token), ("code", &code)])), 401, "code déjà utilisé");
    let next = format!("{:06}", rusty_server::totp::hotp(&raw, rusty_server::totp::step_at(now) + 1));
    let r = a.post(&format!("{}/login/code", f.base)).send_form(&[("token", &token), ("code", &next)]).unwrap();
    assert!(r.header("set-cookie").is_some_and(|c| c.starts_with("rs_session=")), "session ouverte après le code");
    // Un administrateur change les droits d'anna : notification.
    let chef = login(&f, "chef", "motdepasse-chef").unwrap();
    let ccsrf = home_csrf(&f, &chef);
    a.post(&format!("{}/admin", f.base)).set("Cookie", &chef).send_form(&[("csrf", &ccsrf), ("kind", "account"), ("action", "save"), ("id", "anna"), ("role", "user"), ("r_docs", "read")]).ok();
    let feed: rusty_server::notify::Feed = a.get(&format!("{}/api/notifications", f.base)).set("Cookie", &anna).call().unwrap().into_json().unwrap();
    assert_eq!(feed.unread, 1);
    assert_eq!(status(a.post(&format!("{}/api/notifications/read", f.base)).set("Cookie", &anna).set("X-CSRF", &csrf).set("Content-Type", "application/json").send_string("{\"all\":true}")), 204);
    let feed: rusty_server::notify::Feed = a.get(&format!("{}/api/notifications", f.base)).set("Cookie", &anna).call().unwrap().into_json().unwrap();
    assert_eq!(feed.unread, 0);
    // Une clé d'accès n'a pas d'espace compte.
    let k = a.get(&format!("{}/key/{}", f.base, f.key)).call().unwrap();
    let kc = k.header("set-cookie").unwrap().split(';').next().unwrap().to_string();
    assert_eq!(status(a.get(&format!("{}/account", f.base)).set("Cookie", &kc).call()), 403);
}

/// Connexion depuis un autre appareil du réseau (adresse IP du PC, pas 127.0.0.1) : la
/// session doit s'ouvrir et la page d'accueil montrer les partages.
#[test]
fn login_works_through_the_lan_address() {
    let Some(ip) = super::local_ips().into_iter().next() else {
        eprintln!("pas d'adresse réseau : test sauté");
        return;
    };
    let mut f = start();
    // Serveur relancé ouvert sur le réseau (l'ancien est arrêté pour libérer son port).
    if let Some(s) = f.server.take() {
        s.stop();
    }
    f.cfg.write().unwrap().server.lan = true;
    let texts = crate::lang::load(&f.data, "EN_en");
    f.server = Some(Server::start(f.cfg.clone(), f.data.clone(), texts).expect("démarrage sur le réseau"));
    std::thread::sleep(std::time::Duration::from_millis(400));
    let port = f.cfg.read().unwrap().server.port;
    let base = format!("http://{ip}:{port}");
    let page = agent().get(&format!("{base}/")).call().expect("page de connexion par l'IP");
    assert_eq!(page.status(), 200);
    let r = agent().post(&format!("{base}/login")).send_form(&[("user", "anna"), ("password", "motdepasse-anna")]).expect("connexion");
    let cookie = r.header("set-cookie").expect("cookie de session").split(';').next().unwrap().to_string();
    let home = agent().get(&format!("{base}/")).set("Cookie", &cookie).call().unwrap().into_string().unwrap();
    assert!(home.contains("/files/docs/"), "connecté : partages visibles");
}

/// En HTTPS, une adresse tapée sans `https://` (cas courant avec une IP) arrive en HTTP
/// en clair sur le port TLS : le serveur doit rediriger au lieu de couper la connexion.
#[test]
fn plain_http_on_the_https_port_is_redirected() {
    use std::io::{Read, Write};
    let mut f = start();
    // Arrêt réel de l'ancien serveur : il libère son port.
    if let Some(s) = f.server.take() {
        s.stop();
    }
    f.cfg.write().unwrap().server.https = true;
    let texts = crate::lang::load(&f.data, "EN_en");
    f.server = Some(Server::start(f.cfg.clone(), f.data.clone(), texts).expect("démarrage HTTPS"));
    let port = f.cfg.read().unwrap().server.port;
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    write!(s, "GET /files/docs/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = s.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 301"), "redirection : {answer}");
    assert!(answer.contains(&format!("Location: https://127.0.0.1:{port}/files/docs/")), "{answer}");
}

/// Page d'administration : le lien de connexion de chaque clé reste visible, avec l'adresse
/// par laquelle l'administrateur joint le serveur.
#[test]
fn admin_page_shows_the_key_link() {
    let f = start();
    let chef = login(&f, "chef", "motdepasse-chef").unwrap();
    let page = agent().get(&format!("{}/admin", f.base)).set("Cookie", &chef).call().unwrap().into_string().unwrap();
    assert!(page.contains(&format!("{}/key/{}", f.base, f.key)), "lien complet visible");
    assert!(page.contains("value=\"renew\""), "bouton Nouveau lien");
    // Un en-tête Host piégé n'entre pas dans la page.
    let page = agent().get(&format!("{}/admin", f.base)).set("Cookie", &chef).set("Host", "evil\"><script>").call().map(|r| r.into_string().unwrap()).unwrap_or_default();
    assert!(!page.contains("<script>"));
}
