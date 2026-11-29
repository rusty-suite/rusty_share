//! Section « Pare-feu Windows » de la fenêtre Paramètres : règles créées par Windows
//! pour ce programme et bouton pour les retirer (voir `crate::firewall`).

use crate::firewall::{self, FirewallRule, RemoveOutcome};
use crate::lang::Lang;
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, Tone};
use std::sync::mpsc::{self, Receiver};

enum Msg {
    Detected(Result<Vec<FirewallRule>, String>),
    Removed(RemoveOutcome),
}

/// État de la section (les commandes PowerShell durent quelques secondes : fil séparé).
#[derive(Default)]
pub struct State {
    rules: Option<Result<Vec<FirewallRule>, String>>,
    rx: Option<Receiver<Msg>>,
    /// Message de la dernière action (clé de langue + éventuel nombre).
    note: Option<(Tone, String)>,
}

impl State {
    fn busy(&self) -> bool {
        self.rx.is_some()
    }

    fn spawn(&mut self, job: impl FnOnce() -> Msg + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
        self.rx = Some(rx);
    }

    fn detect(&mut self) {
        self.spawn(|| Msg::Detected(exe().map_err(|e| e.to_string()).and_then(|p| firewall::detect(&p))));
    }

    fn remove(&mut self) {
        self.spawn(|| Msg::Removed(exe().map(|p| firewall::remove(&p)).unwrap_or_else(|e| RemoveOutcome::Failed(e.to_string()))));
    }

    /// Réinitialise l'état : la détection est relancée à la prochaine ouverture.
    pub fn reset(&mut self) {
        if !self.busy() {
            self.rules = None;
            self.note = None;
        }
    }
}

fn exe() -> std::io::Result<std::path::PathBuf> {
    std::env::current_exe()
}

pub fn show(state: &mut State, ui: &mut egui::Ui, lang: &Lang) {
    if !firewall::SUPPORTED {
        return;
    }
    // Résultat d'une commande terminée.
    if let Some(msg) = state.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
        state.rx = None;
        match msg {
            Msg::Detected(r) => state.rules = Some(r),
            Msg::Removed(outcome) => {
                state.note = Some(match outcome {
                    RemoveOutcome::Removed => (Tone::Success, lang.t("firewall.removed")),
                    RemoveOutcome::Denied => (Tone::Warning, lang.t("firewall.denied")),
                    RemoveOutcome::Remaining(n) => (Tone::Warning, lang.tf("firewall.remaining", &[("count", &n.to_string())])),
                    RemoveOutcome::Failed(e) => (Tone::Error, format!("{} : {e}", lang.t("firewall.failed"))),
                });
                state.detect();
            }
        }
    }
    if state.rules.is_none() && !state.busy() {
        state.detect();
    }
    if state.busy() {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
    }

    ui.add_space(8.0);
    ui.label(Text::Overline.rich(lang.t("firewall.title")).color(tk::TEXT_SECONDARY));
    ui.label(Text::Caption.rich(lang.t("firewall.help")).color(tk::TEXT_SECONDARY));
    if let Some((tone, text)) = &state.note {
        ui_kit::banner(ui, *tone, text, None);
    }
    let mut has_rules = false;
    match &state.rules {
        None => {
            ui.label(Text::Caption.rich(lang.t("firewall.checking")).color(tk::TEXT_MUTED));
        }
        Some(Err(e)) => ui_kit::banner(ui, Tone::Error, &lang.t("firewall.failed"), Some(e)),
        Some(Ok(rules)) if rules.is_empty() => {
            ui.label(Text::Caption.rich(lang.t("firewall.none")).color(tk::TEXT_MUTED));
        }
        Some(Ok(rules)) => {
            has_rules = true;
            ui.label(Text::Caption.rich(lang.tf("firewall.found", &[("count", &rules.len().to_string())])).color(tk::TEXT_PRIMARY));
            for r in rules {
                ui.label(Text::MonoSmall.rich(format!("{} - {} - {}", r.display, r.direction, r.action)).color(tk::TEXT_SECONDARY));
            }
            ui.label(Text::Caption.rich(lang.t("firewall.admin_help")).color(tk::TEXT_MUTED));
        }
    }
    let busy = state.busy();
    ui.horizontal(|ui| {
        if has_rules && ui_kit::button_enabled(ui, !busy, &lang.t("firewall.remove"), ButtonKind::Primary).clicked() {
            state.note = None;
            state.remove();
        }
        if ui_kit::button_enabled(ui, !busy, &lang.t("firewall.recheck"), ButtonKind::Secondary).clicked() {
            state.note = None;
            state.rules = None;
        }
    });
}
