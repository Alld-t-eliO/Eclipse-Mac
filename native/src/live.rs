//! Per-target polling, with explicit opt-in for each remote profile.
use crate::{
    cockpit, dashboard,
    state::{self, Profile},
    support::*,
    term::safe,
};
use crossterm::event::KeyCode;
use ratatui::{prelude::*, widgets::*};
use serde_json::Value;
use std::{
    thread,
    time::{Duration, Instant},
};

struct Target {
    profile: Option<Profile>,
    enabled: bool,
    next: Instant,
    worker: Option<thread::JoinHandle<R>>,
    display: String,
    details: Vec<String>,
}
fn summary(rows: &[Value]) -> String {
    let Some(v) = rows.last() else {
        return "Aucun relevé".into();
    };
    let status = if v["online"] == false {
        "Indisponible"
    } else if v["alert"] == true {
        "Alerte"
    } else {
        "Relevé"
    };
    let mut line = format!("{status} · {}", safe(state::text(&v["at"])));
    for (k, name) in [("cpu", "CPU"), ("ram", "RAM"), ("disk", "Disque")] {
        let val = v[k]
            .as_f64()
            .map(|n| format!("{n:.0}%"))
            .unwrap_or_else(|| "—".into());
        line.push_str(&format!("  {name} {val}"));
    }
    line
}
fn timeline(rows: &[Value]) -> Vec<String> {
    let recent = &rows[rows.len().saturating_sub(32)..];
    let mut lines: Vec<String> = [("CPU", "cpu"), ("RAM", "ram"), ("Disque", "disk")]
        .into_iter()
        .map(|(label, k)| format!("{label:6} {}", dashboard::plot(recent, k)))
        .collect();
    let mut events = Vec::new();
    let mut active = false;
    for (i, v) in rows.iter().enumerate() {
        let Some(alert) = v["alert"].as_bool() else {
            continue;
        };
        if active != alert {
            let msg = match (i, alert) {
                (0, true) => "Alerte au premier relevé",
                (_, true) => "Début d’alerte",
                _ => "Fin d’alerte",
            };
            events.push(format!("{} · {msg}", safe(state::text(&v["at"]))));
            active = alert;
        }
    }
    lines.push(format!(
        "Incidents · {} relevés · plus récent en haut",
        rows.len()
    ));
    if events.is_empty() {
        lines.push("Aucune transition enregistrée".into());
    }
    lines.extend(events.into_iter().rev());
    lines
}
impl Target {
    fn new(profile: Option<Profile>) -> Self {
        Self {
            enabled: profile.is_none(),
            profile,
            next: Instant::now(),
            worker: None,
            display: "En attente".into(),
            details: vec![],
        }
    }
    fn refresh(&mut self) -> R<String> {
        let id = self.profile.as_ref().map_or("mac", |p| p.tag.as_str());
        let data = state::json(&dashboard::history(id))?;
        let rows = data.as_array().ok_or_else(|| err("Historique invalide"))?;
        self.details = timeline(rows);
        Ok(summary(rows))
    }
    fn tick(&mut self) -> R {
        if self.worker.as_ref().is_some_and(|j| j.is_finished()) {
            let res = self
                .worker
                .take()
                .unwrap()
                .join()
                .map_err(|_| err("Sonde interrompue"))
                .and_then(|r| r);
            let current = self.refresh();
            let res = res.and(current);
            self.display = res.unwrap_or_else(|e| format!("Erreur · {}", safe(&e.to_string())));
            self.next =
                Instant::now() + Duration::from_secs(if self.profile.is_some() { 30 } else { 5 });
        }
        if self.enabled && self.worker.is_none() && Instant::now() >= self.next {
            let p = self.profile.clone();
            self.worker = Some(thread::Builder::new().spawn(move || {
                if let Some(p) = p {
                    crate::network::scheduled_status(&p).map(|_| ())
                } else {
                    crate::local::poll_metrics()
                }
            })?);
        }
        Ok(())
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        if let Some(j) = self.worker.take() {
            let _ = j.join();
        }
    }
}
pub fn open() -> R {
    let mut targets = vec![Target::new(None)];
    targets.extend(
        state::read_profiles(false)?
            .into_iter()
            .map(|p| Target::new(Some(p))),
    );
    let (_reset, mut ui) = cockpit::terminal_ui()?;
    let ink = cockpit::Ink::new();
    let mut list = ListState::default().with_selected(Some(0));
    let mut leaving = false;
    let mut scroll = 0u16;
    let mut last = None;
    let mut hint = "Espace active ou coupe le suivi de la machine sélectionnée";
    loop {
        for t in &mut targets {
            t.tick()?;
        }
        let busy = targets.iter().any(|t| t.worker.is_some());
        if leaving && !busy {
            return Ok(());
        }
        let chosen = list.selected().unwrap_or_default();
        if last != Some(chosen) {
            scroll = 0;
            last = Some(chosen);
            let target = &mut targets[chosen];
            if !target.enabled {
                target.display = target
                    .refresh()
                    .unwrap_or_else(|_| "Aucun historique disponible".into());
            }
        }
        let items = targets.iter().map(|t| {
            let name = t.profile.as_ref().map_or("Mac", |p| p.name.as_str());
            let status = if t.worker.is_some() {
                "Mesure…"
            } else if t.enabled {
                "Actif"
            } else {
                "Inactif"
            };
            ListItem::new(vec![
                Line::from(format!("{name} · {status}")).bold(),
                Line::from(t.display.as_str()),
            ])
        });
        ui.draw(|f| {
            let area = ink.frame(
                f,
                "DIRECT",
                "↑↓ Machine   Espace Suivi   r Mesurer   0 Retour",
            );
            let [body, foot] =
                Layout::vertical([Constraint::Min(2), Constraint::Length(3)]).areas(area);
            let [body, chart] = Layout::vertical([
                Constraint::Min(2),
                Constraint::Length(if body.height >= 11 {
                    body.height.clamp(18, 26) / 2
                } else {
                    0
                }),
            ])
            .areas(body);
            if chart.height > 0 {
                let target = &targets[chosen];
                let name = target.profile.as_ref().map_or("Mac", |p| p.name.as_str());
                let max = target
                    .details
                    .len()
                    .saturating_sub(chart.height.saturating_sub(2) as usize);
                scroll = scroll.min(max as u16);
                let lines: Vec<_> = target
                    .details
                    .iter()
                    .map(|l| Line::from(l.as_str()))
                    .collect();
                f.render_widget(
                    Paragraph::new(lines)
                        .block(ink.panel(&format!("{name} · 0–100 % · Pg↑ Pg↓")))
                        .scroll((scroll, 0)),
                    chart,
                );
            }
            f.render_stateful_widget(
                List::new(items)
                    .block(ink.panel("Mac 5 s · SSH/TLS 30 s"))
                    .highlight_symbol("› ")
                    .highlight_style(ink.selected()),
                body,
                &mut list,
            );
            f.render_widget(
                Paragraph::new(if leaving {
                    "Arrêt après les mesures en cours".into()
                } else {
                    format!("{hint}\n↑ ↓ choisir · Espace suivi · r mesurer les actifs · 0 retour")
                })
                .wrap(Wrap { trim: true }),
                foot,
            );
        })?;
        let Some(k) = cockpit::key(Duration::from_millis(if busy { 250 } else { 1000 }))? else {
            continue;
        };
        if leaving {
            continue;
        }
        let i = list.selected().unwrap_or_default();
        match k {
            KeyCode::Esc | KeyCode::Char('0') => {
                leaving = true;
                for t in &mut targets {
                    t.enabled = false;
                }
            }
            KeyCode::PageUp => scroll = scroll.saturating_sub(4),
            KeyCode::PageDown => scroll = scroll.saturating_add(4),
            KeyCode::Up => list.select(Some(i.saturating_sub(1))),
            KeyCode::Down => list.select(Some((i + 1).min(targets.len() - 1))),
            KeyCode::Char('r') => {
                for t in &mut targets {
                    t.next = Instant::now();
                }
            }
            KeyCode::Char(' ') => {
                if i > 0
                    && !targets[i].enabled
                    && targets[i].worker.is_none()
                    && targets[1..]
                        .iter()
                        .filter(|t| t.enabled || t.worker.is_some())
                        .count()
                        >= 4
                {
                    hint = "Limite de quatre sondes distantes simultanées";
                    continue;
                }
                let t = &mut targets[i];
                t.enabled = !t.enabled;
                t.next = Instant::now();
                hint = "Les mesures en cours se terminent après désactivation";
            }
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transitions() {
        let rows = [false, true, true, false].map(|a| serde_json::json!({"alert":a,"at":"test"}));
        let out = timeline(&rows);
        assert_eq!(out.len(), 6);
        assert!(out[4].contains("Fin") && out[5].contains("Début"));
    }
    #[test]
    fn unavailable() {
        let s = summary(&[serde_json::json!({"online":false,"cpu":3})]);
        assert!(s.contains("Indisponible") && s.contains("CPU 3%") && s.contains("RAM —"));
    }
}
