use crate::{
    state::{app, text},
    support::*,
    term::*,
};
use serde_json::json;

#[derive(Clone, Copy)]
pub enum Priority {
    Info,
    Warning,
    Error,
}
impl Priority {
    fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warning => "ALERTE",
            Self::Error => "ÉCHEC",
        }
    }
}
fn file() -> std::path::PathBuf {
    app().join("notifications-history.json")
}
fn store(priority: Priority, kind: &str, message: &str) -> R {
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _writer = WRITER.lock().map_err(|_| err("Historique occupé"))?;
    let path = file();
    let _lock = lock(&path)?;
    let mut v = load(&path, json!([]))?;
    let rows = v
        .as_array_mut()
        .ok_or_else(|| err("Historique illisible"))?;
    rows.push(json!({"at":now(),"priority":priority.label(),"kind":kind,"message":safe(message)}));
    rows.drain(..rows.len().saturating_sub(200));
    save(&path, &v)
}
pub fn record(priority: Priority, kind: &str, message: &str) {
    if let Err(e) = store(priority, kind, message) {
        eprintln!(
            "Historique des notifications indisponible · {}",
            safe(&e.to_string())
        );
    }
}
pub fn track<T>(kind: &str, result: R<T>) -> R<T> {
    let (level, status) = match &result {
        Ok(_) => (Priority::Info, "réussi"),
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (Priority::Warning, "annulé"),
        Err(_) => (Priority::Error, "échec"),
    };
    record(level, kind, &format!("{kind} · {status}"));
    result
}
pub fn lines(filter: &str) -> R<Vec<String>> {
    let v = load(&file(), json!([]))?;
    let rows = v.as_array().ok_or_else(|| err("Historique illisible"))?;
    Ok(rows
        .iter()
        .rev()
        .filter(|v| match filter {
            "alert" => matches!(text(&v["priority"]), "ALERTE" | "ÉCHEC"),
            "backup" => matches!(
                text(&v["kind"]),
                "Restauration"
                    | "Essai de restauration"
                    | "Export"
                    | "Sauvegarde"
                    | "Copie locale"
                    | "Vérification"
            ),
            _ => true,
        })
        .take(200)
        .map(|row| {
            safe(&format!(
                "{} · {} · {}",
                text(&row["at"]),
                text(&row["priority"]),
                text(&row["message"])
            ))
        })
        .collect())
}
pub fn open() -> R {
    loop {
        header("NOTIFICATIONS");
        let all = lines("all")?;
        ui_line!("{} événements locaux · 200 derniers conservés", all.len());
        for line in all.iter().take(6) {
            ui_line!("{line}");
        }
        match select(&entries(&[
            ("1", "Tout l’historique"),
            ("2", "Alertes et échecs"),
            ("3", "Sauvegardes et restaurations"),
            ("m", "Réglages macOS"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "0" => return Ok(()),
            "m" => crate::dashboard::notifications()?,
            k @ ("1" | "2" | "3") => {
                let list = match k {
                    "1" => all,
                    "2" => lines("alert")?,
                    _ => lines("backup")?,
                };
                if list.is_empty() {
                    page("Aucun événement")?;
                } else {
                    page(&list.join("\n"))?;
                }
            }
            _ => {}
        }
    }
}
