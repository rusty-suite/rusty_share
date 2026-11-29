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
                user: "bob".into(),
                password_hash: auth::hash_password("motdepasse-bob").unwrap(),
                admin: false,
                rights: [("docs".to_string(), Right::ReadWrite)].into(),
            },
        ],
        keys: vec![AccessKey { label: "tablette".into(), key_hash: auth::key_hash(&key), rights: [("docs".to_string(), Right::ReadWrite)].into() }],
        server: ServerSettings { port, https: false, machine_name: String::new(), lan: false, interface: String::new() },
        web: Default::default(),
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
