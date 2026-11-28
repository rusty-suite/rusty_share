//! Essai de bout en bout du vrai serveur (HTTP local) : connexion, droits, navigation,
//! téléchargement, tentatives d'évasion, WebDAV en lecture et en écriture.

use super::Server;
use crate::auth;
use crate::config::{AccessKey, Account, Config, Right, ServerSettings, Share};
use std::sync::{Arc, RwLock};

struct Fixture {
    base: String,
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
    let data = std::env::temp_dir().join(format!("rusty_share_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let docs = data.join("docs");
    let secret = data.join("secret");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(docs.join("a.txt"), b"bonjour").unwrap();
    std::fs::write(docs.join("page.html"), b"<script>alert(1)</script>").unwrap();
    std::fs::write(secret.join("s.txt"), b"secret").unwrap();
    let key = auth::random_token();
    let port = 20000 + (std::process::id() % 20000) as u16;
    let cfg = Config {
        shares: vec![
            Share::folder("docs".into(), docs.clone()),
            Share::folder("secret".into(), secret.clone()),
            Share::collection("lot".into(), vec![docs.join("a.txt"), secret.join("s.txt")]),
        ],
        accounts: vec![Account {
            user: "anna".into(),
            password_hash: auth::hash_password("motdepasse-anna").unwrap(),
            admin: false,
            rights: [("docs".to_string(), Right::Read), ("lot".to_string(), Right::ReadWrite)].into(),
        }],
        keys: vec![AccessKey { label: "tablette".into(), key_hash: auth::key_hash(&key), rights: [("docs".to_string(), Right::ReadWrite)].into() }],
        server: ServerSettings { port, https: false, machine_name: String::new(), lan: false, interface: String::new() },
    };
    let texts = crate::lang::load(&data, "EN_en");
    let server = Server::start(Arc::new(RwLock::new(cfg)), data.clone(), texts).expect("démarrage");
    std::thread::sleep(std::time::Duration::from_millis(300));
    Fixture { base: format!("http://127.0.0.1:{port}"), server: Some(server), data, key }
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
