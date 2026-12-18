//! Demandes d'arrêt ou de redémarrage venues de la page d'administration web.
//!
//! Le serveur tourne dans l'application de bureau ou en service (`serve.rs`) : c'est elle,
//! ou le fil principal du service, qui l'arrête et le relance. La page web dépose une
//! demande ici ; le propriétaire du serveur la lit (il est réveillé par `wake`) et l'exécute. Rien n'est exécuté par la requête web elle-même.

use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlRequest {
    Restart,
    Stop,
}

/// Fonction appelée après le dépôt d'une demande (réveille la fenêtre de l'application).
pub type Wake = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
pub struct Control {
    pending: Mutex<Option<ControlRequest>>,
    wake: Option<Wake>,
}

impl Control {
    pub fn new(wake: Option<Wake>) -> Self {
        Self { pending: Mutex::new(None), wake }
    }

    /// Dépose une demande (la dernière remplace la précédente : un arrêt l'emporte sur un redémarrage).
    pub fn request(&self, req: ControlRequest) {
        if let Ok(mut p) = self.pending.lock() {
            *p = match (*p, req) {
                (Some(ControlRequest::Stop), _) => Some(ControlRequest::Stop),
                _ => Some(req),
            };
        }
        if let Some(w) = &self.wake {
            w();
        }
    }

    /// Retire la demande en attente.
    pub fn take(&self) -> Option<ControlRequest> {
        self.pending.lock().ok().and_then(|mut p| p.take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_taken_once_and_stop_wins() {
        let c = Control::default();
        assert_eq!(c.take(), None);
        c.request(ControlRequest::Restart);
        assert_eq!(c.take(), Some(ControlRequest::Restart));
        assert_eq!(c.take(), None);
        c.request(ControlRequest::Stop);
        c.request(ControlRequest::Restart);
        assert_eq!(c.take(), Some(ControlRequest::Stop));
    }

    #[test]
    fn wake_is_called_on_request() {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        let c = Control::new(Some(Arc::new(move || {
            h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })));
        c.request(ControlRequest::Restart);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
