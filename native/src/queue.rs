//! Persist intent before spawning. Never replay an interrupted operation automatically.
use crate::{cockpit, state, support::*, term::safe, work::Job};
use crossterm::event::KeyCode;
use ratatui::{prelude::*, widgets::*};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum Action {
    Scan,
    Copy,
    Trial,
}
impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Scan => "Analyse Mac",
            Self::Copy => "Copie locale",
            Self::Trial => "Essai de restauration",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Scan => "1",
            Self::Copy => "3",
            Self::Trial => "v",
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum Phase {
    Pending,
    Running,
    Unknown,
    Done,
    Failed,
    Cancelled,
}
impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::Pending => "En attente",
            Self::Running => "En cours",
            Self::Unknown => "Interrompue · vérifier avant relance",
            Self::Done => "Terminée",
            Self::Failed => "Échec",
            Self::Cancelled => "Annulée",
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Task {
    action: Action,
    phase: Phase,
    #[serde(skip)]
    job: Option<Job>,
    #[serde(skip)]
    detail: String,
}
impl Task {
    fn new(action: Action) -> Self {
        Self {
            action,
            phase: Phase::Pending,
            job: None,
            detail: String::new(),
        }
    }
    fn finish(&mut self, result: R<String>) {
        self.phase = match result {
            Ok(_) => Phase::Done,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => Phase::Cancelled,
            Err(_) => Phase::Failed,
        };
        self.detail = safe(&result.unwrap_or_else(|e| e.to_string()));
    }
}
fn restore(data: serde_json::Value) -> R<Vec<Task>> {
    let mut tasks: Vec<Task> = serde_json::from_value(data)?;
    for (i, t) in tasks.iter().enumerate() {
        require(
            !tasks[..i].iter().any(|a| a.action == t.action),
            "Doublon dans la file",
        )?;
    }
    for t in &mut tasks {
        if t.phase == Phase::Running {
            t.phase = Phase::Unknown;
        }
    }
    Ok(tasks)
}
fn next(tasks: &[Task]) -> Option<usize> {
    if tasks.iter().filter(|t| t.job.is_some()).count() >= 2 {
        return None;
    }
    tasks.iter().position(|t| t.phase == Phase::Pending)
}
fn persist(tasks: &[Task]) -> R {
    write(
        &state::app().join("queue.json"),
        &serde_json::to_vec(tasks)?,
    )
}
fn acquire() -> R<(Vec<Task>, std::fs::File)> {
    require(
        cockpit::supported(),
        "La file nécessite un terminal interactif",
    )?;
    let path = state::app().join("queue.json");
    let guard = lock(&path)?;
    Ok((restore(load(&path, serde_json::json!([]))?)?, guard))
}
fn launch(tasks: &mut [Task], i: usize) -> R {
    tasks[i].phase = Phase::Running;
    persist(tasks)?;
    match Job::start(tasks[i].action.key()) {
        Ok(job) => tasks[i].job = Some(job),
        Err(e) => {
            tasks[i].finish(Err(e));
            persist(tasks)?;
        }
    }
    Ok(())
}
// The dashboard owns the same queue lock and job as the dedicated view.
pub struct Direct {
    tasks: Vec<Task>,
    index: usize,
    guard: std::fs::File,
}
impl Direct {
    pub fn start(key: &str) -> R<Self> {
        let (mut tasks, guard) = acquire()?;
        let action = [Action::Scan, Action::Copy, Action::Trial]
            .into_iter()
            .find(|a| a.key() == key)
            .ok_or_else(|| err("Action invalide"))?;
        let index = if let Some(i) = tasks.iter().position(|t| t.action == action) {
            require(
                tasks[i].phase != Phase::Unknown,
                "Opération interrompue · vérifier son état dans la file avec q avant relance",
            )?;
            tasks[i] = Task::new(action);
            i
        } else {
            tasks.push(Task::new(action));
            tasks.len() - 1
        };
        launch(&mut tasks, index)?;
        Ok(Self {
            tasks,
            index,
            guard,
        })
    }
    fn job(&self) -> Option<&Job> {
        self.tasks[self.index].job.as_ref()
    }
    pub fn finished(&self) -> bool {
        self.job().is_none_or(Job::finished)
    }
    pub fn stage(&self) -> (u16, String) {
        self.job().map(Job::stage).unwrap_or_default()
    }
    pub fn cancel(&self) {
        if let Some(j) = self.job() {
            j.cancel()
        }
    }
    pub fn finish(mut self) -> R<String> {
        let t = &mut self.tasks[self.index];
        if let Some(j) = t.job.take() {
            let result = j.finish();
            let display = result
                .as_ref()
                .map(|s| s.to_owned())
                .map_err(|e| std::io::Error::new(e.kind(), e.to_string()));
            t.finish(result);
            persist(&self.tasks)?;
            display
        } else {
            Err(err(&t.detail))
        }
    }
    pub fn manage(self) -> R {
        manage(self.tasks, self.guard, self.index)
    }
}
pub(crate) fn overview() -> R<String> {
    let tasks: Vec<Task> = serde_json::from_value(load(
        &state::app().join("queue.json"),
        serde_json::json!([]),
    )?)?;
    if tasks.is_empty() {
        return Ok("File vide · 1 analyse · 3 copie · v essai de restauration".into());
    }
    Ok(tasks
        .iter()
        .map(|t| {
            format!(
                "{} · {}",
                t.action.label(),
                if t.phase == Phase::Running {
                    "En cours ou interrompue · ouvrir pour vérifier"
                } else {
                    t.phase.label()
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}
pub fn open() -> R {
    let (tasks, guard) = acquire()?;
    manage(tasks, guard, 0)
}
fn manage(mut tasks: Vec<Task>, _guard: std::fs::File, mut selected: usize) -> R {
    let (_reset, mut ui) = cockpit::terminal_ui()?;
    let ink = cockpit::Ink::new();
    let mut running = false;
    let mut leaving = false;
    let mut dirty = false;
    loop {
        for t in &mut tasks {
            if t.job.as_ref().is_some_and(Job::finished) {
                let result = t.job.take().unwrap().finish();
                t.finish(result);
                dirty = true;
            }
        }
        if dirty {
            persist(&tasks)?;
            dirty = false;
        }
        if running {
            while let Some(i) = next(&tasks) {
                launch(&mut tasks, i)?;
            }
        }
        let busy = tasks.iter().any(|t| t.job.is_some());
        if !busy {
            running = false;
            if leaving {
                return Ok(());
            }
        }
        let mut rows = Vec::new();
        for (i, t) in tasks.iter().enumerate() {
            let detail = t
                .job
                .as_ref()
                .map(|j| {
                    let (n, s) = j.stage();
                    format!("{n}% {s}")
                })
                .unwrap_or_else(|| t.detail.clone());
            let title = format!("{} · {}", t.action.label(), t.phase.label());
            rows.push(if i == selected {
                Line::from(title).style(ink.selected())
            } else {
                Line::from(title)
            });
            rows.push(Line::from(detail));
        }
        if rows.is_empty() {
            rows.push(Line::from("File vide · ajoute une action avec 1, 3 ou v"));
        }
        let title = if leaving {
            "Arrêt en cours"
        } else if running {
            "Exécution · deux tâches maximum"
        } else if busy {
            "En cours · nouveaux départs suspendus"
        } else {
            "En pause"
        };
        let help = concat!(
            "1 analyse · 3 copie · v essai · ↑ ↓ choisir\n",
            "Entrée démarrer · p suspendre les prochains départs\n",
            "x annuler · r remettre en attente · d retirer\n",
            "0 sortir et arrêter les tâches actives"
        );
        ui.draw(|f| {
            let area = ink.frame(
                f,
                "OPÉRATIONS",
                "↑↓ Sélection   ↵ Démarrer   x Annuler   0 Retour",
            );
            let [body, foot] =
                Layout::vertical([Constraint::Min(1), Constraint::Length(4)]).areas(area);
            let panel = ink.panel(&format!("FILE LOCALE · {title}"));
            f.render_widget(
                Paragraph::new(rows).block(panel).wrap(Wrap { trim: true }),
                body,
            );
            f.render_widget(Paragraph::new(help).fg(ink.dim), foot);
        })?;
        let Some(key) = cockpit::key(Duration::from_millis(if busy { 180 } else { 60000 }))? else {
            continue;
        };
        if leaving {
            continue;
        }
        match key {
            KeyCode::Esc | KeyCode::Char('0') => {
                running = false;
                leaving = true;
                for j in tasks.iter().filter_map(|t| t.job.as_ref()) {
                    j.cancel()
                }
            }
            KeyCode::Up => selected = selected.saturating_sub(1),
            KeyCode::Down => selected = (selected + 1).min(tasks.len().saturating_sub(1)),
            KeyCode::Enter => running = true,
            KeyCode::Char('p') => running = false,
            KeyCode::Char(c @ ('1' | '3' | 'v')) => {
                let action = match c {
                    '1' => Action::Scan,
                    '3' => Action::Copy,
                    _ => Action::Trial,
                };
                if let Some(i) = tasks.iter().position(|t| t.action == action) {
                    selected = i
                } else {
                    selected = tasks.len();
                    tasks.push(Task::new(action));
                    dirty = true;
                }
            }
            KeyCode::Char(c) if !tasks.is_empty() => {
                let t = &mut tasks[selected];
                match c {
                    'x' if t.job.is_some() => t.job.as_ref().unwrap().cancel(),
                    'x' if t.phase == Phase::Pending => {
                        t.phase = Phase::Cancelled;
                        dirty = true;
                    }
                    'd' if t.job.is_none() => {
                        tasks.remove(selected);
                        selected = selected.min(tasks.len().saturating_sub(1));
                        dirty = true;
                    }
                    'r' if t.job.is_none() && !running => {
                        *t = Task::new(t.action);
                        dirty = true;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crash_recovery() {
        let list=restore(serde_json::json!([{"action":"Copy","phase":"Running"},{"action":"Trial","phase":"Pending"}])).unwrap();
        assert_eq!(list[0].phase, Phase::Unknown);
        assert_eq!(next(&list), Some(1));
        assert!(restore(serde_json::json!([{"action":"Copy","phase":"Pending"},{"action":"Copy","phase":"Running"}])).is_err());
        assert!(restore(serde_json::json!([{"action":"Other","phase":"Pending"}])).is_err());
    }
}
