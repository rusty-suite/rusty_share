//! Journal d'annulation par session (Ctrl+Z dans la vue web) : garde les dernières
//! actions réversibles (déplacement, renommage, suppression vers la corbeille).
//!
//! Le journal est en mémoire et lié à la session : il disparaît avec elle. Un utilisateur
//! n'annule donc jamais que ses propres actions de la session en cours.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Nombre d'actions gardées par session.
pub const MAX_ENTRIES: usize = 50;
/// Durée d'oubli d'un journal inactif.
const IDLE: Duration = Duration::from_secs(8 * 3600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Undo {
    /// Déplacement ou renommage : remettre `to_rel` en `from_rel`.
    Move { share: String, from_rel: String, to_rel: String },
    /// Suppression : sortir l'élément de la corbeille.
    Delete { share: String, trash_id: String },
}

impl Undo {
    pub fn share(&self) -> &str {
        match self {
            Undo::Move { share, .. } | Undo::Delete { share, .. } => share,
        }
    }
}

#[derive(Default)]
pub struct Journal {
    by_session: Mutex<HashMap<String, (Vec<Undo>, Instant)>>,
}

impl Journal {
    /// Ajoute une action ; la plus ancienne est oubliée au-delà de `MAX_ENTRIES`.
    pub fn push(&self, session: &str, entry: Undo) {
        let Ok(mut map) = self.by_session.lock() else { return };
        map.retain(|_, (_, seen)| seen.elapsed() < IDLE);
        let (list, seen) = map.entry(session.to_string()).or_insert_with(|| (Vec::new(), Instant::now()));
        list.push(entry);
        if list.len() > MAX_ENTRIES {
            list.remove(0);
        }
        *seen = Instant::now();
    }

    /// Dernière action de la session (retirée du journal).
    pub fn pop(&self, session: &str) -> Option<Undo> {
        self.by_session.lock().ok()?.get_mut(session)?.0.pop()
    }

    pub fn forget(&self, session: &str) {
        if let Ok(mut map) = self.by_session.lock() {
            map.remove(session);
        }
    }

    #[cfg(test)]
    pub fn len(&self, session: &str) -> usize {
        self.by_session.lock().ok().and_then(|m| m.get(session).map(|e| e.0.len())).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mv(n: u32) -> Undo {
        Undo::Move { share: "docs".into(), from_rel: format!("a{n}"), to_rel: format!("b{n}") }
    }

    #[test]
    fn undo_is_last_in_first_out_and_per_session() {
        let j = Journal::default();
        j.push("s1", mv(1));
        j.push("s1", mv(2));
        j.push("s2", mv(9));
        assert_eq!(j.pop("s1"), Some(mv(2)));
        assert_eq!(j.pop("s1"), Some(mv(1)));
        assert_eq!(j.pop("s1"), None);
        assert_eq!(j.pop("s2"), Some(mv(9)));
        assert_eq!(j.pop("inconnue"), None);
    }

    #[test]
    fn journal_is_capped_and_forgotten() {
        let j = Journal::default();
        for i in 0..(MAX_ENTRIES as u32 + 10) {
            j.push("s", mv(i));
        }
        assert_eq!(j.len("s"), MAX_ENTRIES);
        assert_eq!(j.pop("s"), Some(mv(MAX_ENTRIES as u32 + 9)));
        j.forget("s");
        assert_eq!(j.len("s"), 0);
    }

    #[test]
    fn entries_know_their_share() {
        assert_eq!(mv(1).share(), "docs");
        assert_eq!(Undo::Delete { share: "photos".into(), trash_id: "x".into() }.share(), "photos");
    }
}
