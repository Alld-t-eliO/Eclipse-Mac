//! Structured interaction for the native window. Only enabled by the explicit
//! desktop entry point. Authentication, validation and auditing stay in each action.
use crate::{admin, network, state, support::*, term};
use serde_json::json;
use std::{
    cell::RefCell,
    io::{self, BufRead, Read, Write},
};

#[derive(Default)]
struct Screen {
    title: String,
    lines: Vec<String>,
    task: String,
    receipts: String,
    note: String,
}
thread_local! { static SCREEN:RefCell<Option<Screen>>=const{RefCell::new(None)}; }
pub fn active() -> bool {
    SCREEN.with_borrow(Option::is_some)
}
pub fn title(s: &str) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(ui) = screen {
            ui.title = term::safe(s)
        }
    });
}
pub fn line(s: &str) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(ui) = screen {
            ui.lines.extend(
                s.lines()
                    .take(5000usize.saturating_sub(ui.lines.len()))
                    .map(term::safe),
            );
        }
    });
}
pub fn begin(title: &str) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(ui) = screen {
            ui.task = term::safe(title);
        }
    });
    live("");
}
pub fn live(tail: &str) {
    SCREEN.with_borrow(|screen| {
        if let Some(ui) = screen {
            if ui.task.is_empty() {
                return;
            }
            let frame =
                json!({"kind":"running","title":ui.task,"lines":[],"prompt":tail,"choices":[]});
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "\u{1e}{frame}").and_then(|_| out.flush());
        }
    });
}
pub fn receipt(body: &str) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(ui) = screen {
            ui.task.clear();
            if ui.receipts.len() < 512 * 1024 {
                ui.receipts.push_str(body);
                ui.receipts.push_str("\n\n");
            } else if !ui.receipts.ends_with("Activité.") {
                ui.receipts.push_str("Suite disponible dans Activité.");
            }
        }
    });
}
pub fn note(s: &str) {
    SCREEN.with_borrow_mut(|screen| {
        if let Some(ui) = screen {
            ui.note = term::safe(s);
        }
    });
}
fn emit(kind: &str, prompt: &str, menu: &[(String, String)]) -> R {
    let frame=SCREEN.with_borrow_mut(|screen|{
        let ui=screen.as_mut().expect("desktop session");
        let choices=menu.iter().map(|(key,label)|json!({"key":key,"label":term::safe(label)})).collect::<Vec<_>>();
        let receipt=if matches!(kind,"done"|"error") {std::mem::take(&mut ui.receipts)}else{String::new()};
        let prompt=if kind=="done"{ui.note.clone()}else{term::safe(prompt)};
        json!({"kind":kind,"title":ui.title,"lines":std::mem::take(&mut ui.lines),"prompt":prompt,"choices":choices,"receipt":receipt})
    });
    let mut out = io::stdout().lock();
    writeln!(out, "\u{1e}{frame}")?;
    out.flush()
}
pub fn input(kind: &str, prompt: &str, menu: &[(String, String)]) -> R<String> {
    emit(kind, prompt, menu)?;
    let mut value = String::new();
    io::stdin().lock().take(4098).read_line(&mut value)?;
    require(
        value.ends_with('\n') && value.len() <= 4097,
        "Saisie interrompue ou trop longue",
    )?;
    value.pop();
    require(!value.contains(['\n', '\r', '\0']), "Caractère interdit")?;
    if kind == "password" {
        return Ok(value);
    }
    let value = value.trim().to_owned();
    require(
        menu.is_empty() || menu.iter().any(|(key, _)| key == &value),
        "Choix invalide",
    )?;
    Ok(value)
}
fn selected(tag: &str) -> R<state::Profile> {
    state::read_profiles(false)?
        .into_iter()
        .find(|p| p.tag == tag)
        .ok_or_else(|| err("Profil modifié ou retiré. Actualise les serveurs."))
}
pub fn console(op: &str, tag: &str) -> R {
    require(matches!(op, "ssh" | "sftp"), "Session inconnue")?;
    network::request(&selected(tag)?, op, &[]).map(drop)
}
fn action(op: &str, tag: Option<&str>) -> R {
    if let Some(tag) = tag {
        let p = selected(tag)?;
        title(&p.name);
        return match op {
            "status" => {
                let measurements = network::scheduled_status(&p).map_err(|e| {
                    if e.to_string()=="Probe failed" {err("Contrôle SSH en échec. Vérifie la clé, l’agent SSH et la disponibilité du serveur.")} else {e}
                })?;
                let fields: Vec<_> = measurements.trim_end().split('\t').collect();
                require(fields.len() == 8, "Relevé incomplet")?;
                for (label, value) in ["CPU", "Mémoire", "Stockage"].iter().zip(&fields[3..6]) {
                    line(&format!(
                        "{label}   {}",
                        if *value == "-" {
                            "Indisponible".to_string()
                        } else {
                            format!("{value} %")
                        }
                    ));
                }
                line(&format!("Services en échec   {}", fields[7]));
                Ok(())
            }
            "volumes" | "inventory" => {
                line(&network::request(&p, op, &[])?);
                Ok(())
            }
            "docker" => crate::remote::open(&p, "5"),
            "files" => crate::remote::open(&p, "4"),
            "backups" => admin::backups(&p),
            "automations" => crate::tasks::automations(Some(&p)),
            "edit" | "remove" => network::edit(op, Some(&p)),
            _ => Err(err("Action serveur inconnue")),
        };
    }
    match op {
        "metrics" => admin::action("metrics"),
        "add" => network::edit("add", None),
        "schedule" => crate::scheduler::menu(),
        "compare-copies" => crate::comparison::open(&crate::files::recovery()),
        "process-manager" => admin::action("processes"),
        "protection" => admin::action("security"),
        "backups" | "settings" | "health" | "notifications" | "journal" | "maintenance"
        | "diagnostics" | "explorer" | "files" | "recovery" | "scripts" | "automations"
        | "plugins" | "notes" | "doctor" | "alerts" => admin::action(op),
        _ => Err(err("Action locale inconnue")),
    }
}
pub fn run(op: &str, tag: Option<&str>) -> R {
    SCREEN.with_borrow_mut(|s| *s = Some(Screen::default()));
    match action(op, tag) {
        Ok(()) => emit("done", "", &[]),
        Err(e) => emit("error", &e.to_string(), &[]),
    }
}
