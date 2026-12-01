//! Relais de licences : partager une clé de licence (dongle) branchée sur ce serveur.
//!
//! Principe (validé avec l'utilisateur) : le dongle ne parle qu'à la machine où il est
//! branché. Le logiciel de licence du fabricant (CodeMeter, Sentinel, FlexLM…) y tourne en
//! « serveur réseau » ; Rusty Share ne l'expose pas sur le réseau mais le fait passer par
//! un tunnel chiffré, réservé aux comptes autorisés. Côté client, l'assistant de Rusty Share
//! ouvre un port local (`localhost`) relié au tunnel : le logiciel sous licence croit que
//! le serveur de licences est local.
//!
//! Partage équitable (« file d'attente ») : chaque licence a un nombre de postes (ceux
//! achetés). Au-delà, les demandes attendent leur tour ; un poste inutilisé (aucun trafic)
//! est libéré automatiquement, une durée maximale peut être imposée, et l'administrateur
//! voit la file et peut terminer une session. Le nombre de postes de la licence n'est
//! jamais dépassé : ce n'est pas un contournement de licence.
//!
//! Ce module ne contient que les réglages et la logique (testables sans réseau) ; le
//! tunnel est dans `server::licenses`, l'assistant client dans `license_client`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Logiciel de licence du fabricant (port par défaut de son serveur réseau).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Vendor {
    #[default]
    CodeMeter,
    Sentinel,
    FlexLm,
    Other,
}

impl Vendor {
    pub const ALL: [Vendor; 4] = [Vendor::CodeMeter, Vendor::Sentinel, Vendor::FlexLm, Vendor::Other];

    pub fn key(self) -> &'static str {
        match self {
            Vendor::CodeMeter => "licenses.vendor_codemeter",
            Vendor::Sentinel => "licenses.vendor_sentinel",
            Vendor::FlexLm => "licenses.vendor_flexlm",
            Vendor::Other => "licenses.vendor_other",
        }
    }

    /// Port du serveur de licences réseau du fabricant (modifiable par licence).
    pub fn default_port(self) -> u16 {
        match self {
            Vendor::CodeMeter => 22350,
            Vendor::Sentinel => 1947,
            Vendor::FlexLm => 27000,
            Vendor::Other => 0,
        }
    }
}

/// Une licence partagée (réglages, dans `share.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct License {
    /// Nom visible (adresse, page web) : mêmes règles qu'un nom de partage.
    pub name: String,
    #[serde(default)]
    pub vendor: Vendor,
    /// Serveur de licences du fabricant, vu depuis cette machine (en général lui-même).
    #[serde(default = "default_host")]
    pub host: String,
    pub port: u16,
    /// Postes utilisables en même temps (ceux de la licence achetée).
    #[serde(default = "one")]
    pub seats: u32,
    /// Libération automatique après ce temps sans trafic (secondes ; 0 = jamais).
    #[serde(default = "default_idle")]
    pub idle_release_secs: u64,
    /// Durée maximale d'une session (secondes ; 0 = sans limite).
    #[serde(default)]
    pub max_session_secs: u64,
    /// Comptes autorisés à monter cette licence.
    #[serde(default)]
    pub accounts: BTreeSet<String>,
}

fn default_host() -> String {
    "127.0.0.1".into()
}
fn one() -> u32 {
    1
}
fn default_idle() -> u64 {
    300
}

impl License {
    pub fn new(name: String, vendor: Vendor) -> Self {
        Self {
            name,
            vendor,
            host: default_host(),
            port: vendor.default_port(),
            seats: 1,
            idle_release_secs: default_idle(),
            max_session_secs: 0,
            accounts: BTreeSet::new(),
        }
    }

    pub fn allows(&self, user: &str) -> bool {
        self.accounts.contains(user)
    }
}

/// État d'une demande (« montage ») vu par le client et l'administrateur.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MountState {
    /// Poste attribué : le tunnel est ouvert.
    Active,
    /// En attente ; `position` commence à 1.
    Queued { position: usize },
    /// Terminée (libérée, expirée, terminée par l'administrateur, licence retirée).
    Ended { reason: EndReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    Released,
    Idle,
    MaxDuration,
    Killed,
    Removed,
}

impl EndReason {
    pub fn key(self) -> &'static str {
        match self {
            EndReason::Released => "licenses.end_released",
            EndReason::Idle => "licenses.end_idle",
            EndReason::MaxDuration => "licenses.end_max",
            EndReason::Killed => "licenses.end_killed",
            EndReason::Removed => "licenses.end_removed",
        }
    }
}

/// Une demande de poste.
#[derive(Clone, Debug)]
pub struct Mount {
    pub id: u64,
    /// Jeton secret du tunnel (dans le lien `rusty-share://`, jamais journalisé).
    pub token: String,
    pub license: String,
    pub user: String,
    pub client: String,
    pub requested: Instant,
    /// Moment où le poste a été attribué (None = en attente).
    pub granted: Option<Instant>,
    pub last_activity: Instant,
    /// Connexions du tunnel ouvertes en ce moment.
    pub connections: u32,
    pub bytes: u64,
    /// Incrémenté pour couper les connexions ouvertes (session terminée).
    pub generation: u64,
}

/// Ligne de la vue d'administration (copie, sans jeton).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountView {
    pub id: u64,
    pub license: String,
    pub user: String,
    pub client: String,
    pub state: MountState,
    /// Secondes depuis la demande, l'attribution, et depuis le dernier trafic.
    pub waited_secs: u64,
    pub active_secs: u64,
    pub idle_secs: u64,
    pub connections: u32,
    pub bytes: u64,
}

/// Statistiques par licence (depuis le démarrage de l'application).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    /// Demandes servies (poste attribué).
    pub served: u64,
    /// Attente moyenne avant d'obtenir un poste, en secondes.
    pub avg_wait_secs: f64,
    /// Durée moyenne d'une session terminée, en secondes.
    pub avg_session_secs: f64,
    /// Temps moyen d'établissement d'une connexion au serveur de licences, en ms.
    pub avg_connect_ms: f64,
    pub connections: u64,
    pub ended: u64,
}

#[derive(Default)]
struct Acc {
    served: u64,
    wait_total: f64,
    ended: u64,
    session_total: f64,
    connections: u64,
    connect_total_ms: f64,
}

#[derive(Default)]
struct Inner {
    next: u64,
    active: Vec<Mount>,
    queue: VecDeque<Mount>,
    /// Sessions terminées récemment (le client lit la raison), gardées quelques minutes.
    ended: Vec<(Mount, EndReason, Instant)>,
    stats: std::collections::HashMap<String, Acc>,
}

/// Gestion des postes, de la file d'attente et des statistiques. Une par serveur en marche
/// (`Server::licenses`), partagée entre le serveur web (tunnel, pages) et l'onglet de
/// supervision de l'application de bureau.
#[derive(Default)]
pub struct Broker {
    inner: Mutex<Inner>,
}

/// Temps pendant lequel une session terminée reste consultable par son client.
const ENDED_KEEP: Duration = Duration::from_secs(600);

impl Broker {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // Un fil qui a paniqué ne doit pas bloquer tous les autres : l'état reste cohérent
        // (chaque opération le laisse valide avant de rendre la main).
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Nouvelle demande de poste : attribué tout de suite s'il en reste, sinon en file.
    /// Une demande déjà en cours du même compte depuis le même client est réutilisée.
    pub fn request(&self, lic: &License, user: &str, client: &str, token: String, now: Instant) -> (u64, String) {
        let mut g = self.lock();
        let existing = g
            .active
            .iter()
            .chain(g.queue.iter())
            .find(|m| m.license == lic.name && m.user == user && m.client == client)
            .map(|m| (m.id, m.token.clone()));
        if let Some(found) = existing {
            return found;
        }
        g.next += 1;
        let id = g.next;
        let m = Mount {
            id,
            token: token.clone(),
            license: lic.name.clone(),
            user: user.into(),
            client: client.into(),
            requested: now,
            granted: None,
            last_activity: now,
            connections: 0,
            bytes: 0,
            generation: 0,
        };
        g.queue.push_back(m);
        promote(&mut g, lic, now);
        (id, token)
    }

    /// État d'une demande, par son jeton.
    pub fn state(&self, token: &str) -> Option<(String, MountState)> {
        let g = self.lock();
        if let Some(m) = g.active.iter().find(|m| m.token == token) {
            return Some((m.license.clone(), MountState::Active));
        }
        if let Some(m) = g.queue.iter().find(|m| m.token == token) {
            // Position dans la file de CETTE licence (les autres licences ont leur propre file).
            let position = g.queue.iter().filter(|o| o.license == m.license).take_while(|o| o.id != m.id).count() + 1;
            return Some((m.license.clone(), MountState::Queued { position }));
        }
        g.ended.iter().find(|(m, _, _)| m.token == token).map(|(m, r, _)| (m.license.clone(), MountState::Ended { reason: *r }))
    }

    /// Le tunnel peut-il s'ouvrir pour ce jeton ? Renvoie la génération à surveiller.
    pub fn open_connection(&self, token: &str, now: Instant) -> Option<(u64, String)> {
        let mut g = self.lock();
        let m = g.active.iter_mut().find(|m| m.token == token)?;
        m.connections += 1;
        m.last_activity = now;
        Some((m.generation, m.license.clone()))
    }

    /// Fin d'une connexion du tunnel.
    pub fn close_connection(&self, token: &str, now: Instant) {
        let mut g = self.lock();
        if let Some(m) = g.active.iter_mut().find(|m| m.token == token) {
            m.connections = m.connections.saturating_sub(1);
            m.last_activity = now;
        }
    }

    /// Trafic sur le tunnel (repousse la libération pour inactivité).
    pub fn activity(&self, token: &str, bytes: u64, now: Instant) {
        let mut g = self.lock();
        if let Some(m) = g.active.iter_mut().find(|m| m.token == token) {
            m.bytes += bytes;
            m.last_activity = now;
        }
    }

    /// Temps d'établissement d'une connexion au serveur de licences (statistique).
    pub fn record_connect(&self, license: &str, elapsed: Duration) {
        let mut g = self.lock();
        let acc = g.stats.entry(license.into()).or_default();
        acc.connections += 1;
        acc.connect_total_ms += elapsed.as_secs_f64() * 1000.0;
    }

    /// Licence et jeton d'une demande en cours de `user` (sa page web montre le lien).
    pub fn token_for(&self, id: u64, user: &str) -> Option<(String, String)> {
        let g = self.lock();
        g.active.iter().chain(g.queue.iter()).find(|m| m.id == id && m.user == user).map(|m| (m.license.clone(), m.token.clone()))
    }

    /// La connexion `generation` de ce jeton doit-elle encore vivre ?
    pub fn still_valid(&self, token: &str, generation: u64) -> bool {
        self.lock().active.iter().any(|m| m.token == token && m.generation == generation)
    }

    /// Fin d'une demande (libération par le client, ou par l'administrateur avec `Killed`).
    pub fn end(&self, id: u64, reason: EndReason, licenses: &[License], now: Instant) -> bool {
        let mut g = self.lock();
        let found = end_inner(&mut g, |m| m.id == id, reason, now);
        reorganize(&mut g, licenses, now);
        found
    }

    /// Fin par jeton (bouton « Libérer » du client).
    pub fn release(&self, token: &str, licenses: &[License], now: Instant) -> bool {
        let mut g = self.lock();
        let found = end_inner(&mut g, |m| m.token == token, EndReason::Released, now);
        reorganize(&mut g, licenses, now);
        found
    }

    /// Entretien périodique : inactivité, durée maximale, licences retirées, file.
    pub fn tick(&self, licenses: &[License], now: Instant) {
        let mut g = self.lock();
        let mut expired = Vec::new();
        for m in &g.active {
            let Some(lic) = licenses.iter().find(|l| l.name == m.license) else {
                expired.push((m.id, EndReason::Removed));
                continue;
            };
            // Inactivité : seulement sans connexion ouverte (une connexion ouverte et
            // silencieuse peut être une session de licence parfaitement vivante).
            if lic.idle_release_secs > 0 && m.connections == 0 && now.duration_since(m.last_activity).as_secs() >= lic.idle_release_secs {
                expired.push((m.id, EndReason::Idle));
            } else if lic.max_session_secs > 0 && m.granted.is_some_and(|t| now.duration_since(t).as_secs() >= lic.max_session_secs) {
                expired.push((m.id, EndReason::MaxDuration));
            }
        }
        let gone: Vec<u64> = g.queue.iter().filter(|m| !licenses.iter().any(|l| l.name == m.license)).map(|m| m.id).collect();
        expired.extend(gone.into_iter().map(|id| (id, EndReason::Removed)));
        for (id, reason) in expired {
            end_inner(&mut g, |m| m.id == id, reason, now);
        }
        g.ended.retain(|(_, _, at)| now.duration_since(*at) < ENDED_KEEP);
        reorganize(&mut g, licenses, now);
    }

    /// Vue d'administration : postes occupés puis file, licence par licence.
    pub fn view(&self, now: Instant) -> Vec<MountView> {
        let g = self.lock();
        let row = |m: &Mount, state: MountState| MountView {
            id: m.id,
            license: m.license.clone(),
            user: m.user.clone(),
            client: m.client.clone(),
            state,
            waited_secs: m.granted.unwrap_or(now).duration_since(m.requested).as_secs(),
            active_secs: m.granted.map(|t| now.duration_since(t).as_secs()).unwrap_or(0),
            idle_secs: now.duration_since(m.last_activity).as_secs(),
            connections: m.connections,
            bytes: m.bytes,
        };
        let mut out: Vec<MountView> = g.active.iter().map(|m| row(m, MountState::Active)).collect();
        for m in &g.queue {
            let position = g.queue.iter().filter(|o| o.license == m.license).take_while(|o| o.id != m.id).count() + 1;
            out.push(row(m, MountState::Queued { position }));
        }
        out
    }

    pub fn stats(&self, license: &str) -> Stats {
        let g = self.lock();
        let Some(a) = g.stats.get(license) else { return Stats::default() };
        let avg = |total: f64, n: u64| if n == 0 { 0.0 } else { total / n as f64 };
        Stats {
            served: a.served,
            avg_wait_secs: avg(a.wait_total, a.served),
            avg_session_secs: avg(a.session_total, a.ended),
            avg_connect_ms: avg(a.connect_total_ms, a.connections),
            connections: a.connections,
            ended: a.ended,
        }
    }
}

/// Retire une demande (poste occupé ou file) et la garde parmi les terminées.
fn end_inner(g: &mut Inner, pick: impl Fn(&Mount) -> bool, reason: EndReason, now: Instant) -> bool {
    let mut removed = None;
    if let Some(i) = g.active.iter().position(&pick) {
        removed = Some(g.active.remove(i));
    } else if let Some(i) = g.queue.iter().position(&pick) {
        removed = g.queue.remove(i);
    }
    let Some(mut m) = removed else { return false };
    if let Some(t) = m.granted {
        let acc = g.stats.entry(m.license.clone()).or_default();
        acc.ended += 1;
        acc.session_total += now.duration_since(t).as_secs_f64();
    }
    // Les connexions ouvertes voient la génération changer et se ferment.
    m.generation += 1;
    log::info!("Licence {} : session de {} terminée ({reason:?})", m.license, m.user);
    g.ended.push((m, reason, now));
    true
}

/// Attribue les postes libres aux premiers de la file, pour chaque licence.
fn reorganize(g: &mut Inner, licenses: &[License], now: Instant) {
    for lic in licenses {
        promote(g, lic, now);
    }
}

fn promote(g: &mut Inner, lic: &License, now: Instant) {
    loop {
        let used = g.active.iter().filter(|m| m.license == lic.name).count() as u32;
        if used >= lic.seats.max(1) {
            return;
        }
        let Some(i) = g.queue.iter().position(|m| m.license == lic.name) else { return };
        let Some(mut m) = g.queue.remove(i) else { return };
        m.granted = Some(now);
        m.last_activity = now;
        let acc = g.stats.entry(lic.name.clone()).or_default();
        acc.served += 1;
        acc.wait_total += now.duration_since(m.requested).as_secs_f64();
        log::info!("Licence {} : poste attribué à {}", lic.name, m.user);
        g.active.push(m);
    }
}

/// Lien qui ouvre l'assistant client : `rusty-share://mount?…`.
pub fn mount_link(server: &str, license: &str, token: &str, local_port: u16, fingerprint: Option<&str>) -> String {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    let e = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let mut link = format!("rusty-share://mount?server={}&license={}&token={}&port={local_port}", e(server), e(license), e(token));
    if let Some(fp) = fingerprint {
        link.push_str(&format!("&fp={}", e(fp)));
    }
    link
}

/// Durée lisible (« 2 min 05 s », « 1 h 03 min »).
pub fn human_secs(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min {:02} s", s / 60, s % 60),
        s => format!("{} h {:02} min", s / 3600, (s % 3600) / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lic(seats: u32) -> License {
        let mut l = License::new("cad".into(), Vendor::CodeMeter);
        l.seats = seats;
        l.idle_release_secs = 60;
        l
    }

    #[test]
    fn seats_are_never_exceeded_and_queue_is_served_in_order() {
        let b = Broker::default();
        let l = lic(1);
        let t0 = Instant::now();
        let (a, ta) = b.request(&l, "anna", "10.0.0.2", "ta".into(), t0);
        let (_, tb) = b.request(&l, "bob", "10.0.0.3", "tb".into(), t0);
        let (_, tc) = b.request(&l, "carl", "10.0.0.4", "tc".into(), t0);
        assert_eq!(b.state(&ta).unwrap().1, MountState::Active);
        assert_eq!(b.state(&tb).unwrap().1, MountState::Queued { position: 1 });
        assert_eq!(b.state(&tc).unwrap().1, MountState::Queued { position: 2 });
        assert!(b.open_connection(&tb, t0).is_none(), "en file : pas de tunnel");
        // Anna libère : Bob obtient le poste, Carl avance.
        let t1 = t0 + Duration::from_secs(30);
        assert!(b.end(a, EndReason::Released, &[l.clone()], t1));
        assert_eq!(b.state(&tb).unwrap().1, MountState::Active);
        assert_eq!(b.state(&tc).unwrap().1, MountState::Queued { position: 1 });
        assert_eq!(b.state(&ta).unwrap().1, MountState::Ended { reason: EndReason::Released });
        let s = b.stats("cad");
        assert_eq!(s.served, 2);
        assert!((s.avg_wait_secs - 15.0).abs() < 0.01, "attente moyenne : (0 + 30) / 2");
        assert!((s.avg_session_secs - 30.0).abs() < 0.01);
    }

    #[test]
    fn idle_seats_are_released_but_not_while_a_connection_is_open() {
        let b = Broker::default();
        let l = lic(1);
        let t0 = Instant::now();
        let (_, ta) = b.request(&l, "anna", "pc1", "ta".into(), t0);
        let (_, tb) = b.request(&l, "bob", "pc2", "tb".into(), t0);
        let (generation, _) = b.open_connection(&ta, t0).unwrap();
        // Connexion ouverte : jamais libérée pour inactivité.
        b.tick(&[l.clone()], t0 + Duration::from_secs(600));
        assert_eq!(b.state(&ta).unwrap().1, MountState::Active);
        b.close_connection(&ta, t0 + Duration::from_secs(600));
        b.tick(&[l.clone()], t0 + Duration::from_secs(661));
        assert_eq!(b.state(&ta).unwrap().1, MountState::Ended { reason: EndReason::Idle });
        assert!(!b.still_valid(&ta, generation));
        assert_eq!(b.state(&tb).unwrap().1, MountState::Active);
    }

    #[test]
    fn admin_kill_max_duration_and_removed_license() {
        let b = Broker::default();
        let mut l = lic(2);
        l.max_session_secs = 100;
        let t0 = Instant::now();
        let (a, ta) = b.request(&l, "anna", "pc1", "ta".into(), t0);
        let (_, tb) = b.request(&l, "bob", "pc2", "tb".into(), t0);
        // Même compte, même poste : la demande est réutilisée (pas de second poste).
        assert_eq!(b.request(&l, "anna", "pc1", "autre".into(), t0).1, "ta");
        let (generation, _) = b.open_connection(&tb, t0).unwrap();
        assert!(b.end(a, EndReason::Killed, &[l.clone()], t0));
        assert_eq!(b.state(&ta).unwrap().1, MountState::Ended { reason: EndReason::Killed });
        b.tick(&[l.clone()], t0 + Duration::from_secs(100));
        assert_eq!(b.state(&tb).unwrap().1, MountState::Ended { reason: EndReason::MaxDuration });
        assert!(!b.still_valid(&tb, generation));
        let (_, tc) = b.request(&l, "carl", "pc3", "tc".into(), t0);
        b.tick(&[], t0 + Duration::from_secs(1));
        assert_eq!(b.state(&tc).unwrap().1, MountState::Ended { reason: EndReason::Removed });
        assert!(b.view(t0).is_empty());
    }

    #[test]
    fn link_and_durations() {
        let link = mount_link("https://pc.local:8443/", "cad 1", "a-b_c", 22350, Some("AB:CD"));
        assert!(link.starts_with("rusty-share://mount?server=https%3A%2F%2Fpc%2Elocal%3A8443%2F&license=cad%201&token=a%2Db%5Fc&port=22350&fp=AB%3ACD"));
        assert_eq!(human_secs(42), "42 s");
        assert_eq!(human_secs(125), "2 min 05 s");
        assert_eq!(human_secs(3780), "1 h 03 min");
    }
}
