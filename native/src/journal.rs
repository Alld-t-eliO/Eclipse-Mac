use crate::{audit, support::*, term::*};
use std::io::Write;

fn matches(entry: &audit::Entry, query: &str, status: Option<bool>) -> bool {
    (status.is_none() || status == entry.success)
        && (query.is_empty() || entry.summary.to_lowercase().contains(query))
}

fn export(rows: &[&str]) -> R<String> {
    audit::interactive("journal-export", || {
        let p = export_private("journal-", ".txt", |out| {
            for line in rows {
                writeln!(out, "{line}")?;
            }
            Ok(())
        })?;
        Ok(p.display().to_string())
    })
}

pub fn open() -> R {
    let mut actions = false;
    let mut query = String::new();
    let mut status = None;
    let (mut count, mut data) = audit::entries(usize::MAX)?;
    loop {
        header(if actions {
            "ACTIONS UTILISATEUR"
        } else {
            "JOURNAL VÉRIFIÉ"
        });
        let rows: Vec<_> = data
            .iter()
            .filter(|e| (!actions || e.user_action) && matches(e, &query, status))
            .map(|e| e.summary.as_str())
            .collect();
        ui_line!(
            "{} événements vérifiés · {} résultats sur {} événements conservés",
            count,
            rows.len(),
            data.len()
        );
        ui_line!(
            "Recherche « {} » · {}",
            query,
            match status {
                None => "Tous",
                Some(true) => "Succès",
                Some(false) => "Échecs",
            }
        );
        for row in rows.iter().take(6) {
            ui_line!("{row}");
        }
        match select(&entries(&[
            ("/", "Rechercher (vide pour effacer)"),
            ("u", "Actions utilisateur / journal complet"),
            ("f", "Tous / échecs / succès"),
            ("a", "Afficher les résultats"),
            ("e", "Exporter les résultats en texte"),
            ("r", "Revérifier le journal"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "0" => return Ok(()),
            "/" => query = safe(&crate::ask("Recherche")?).to_lowercase(),
            "u" => actions = !actions,
            "f" => {
                status = match status {
                    None => Some(false),
                    Some(false) => Some(true),
                    Some(true) => None,
                }
            }
            "a" | "e" if rows.is_empty() => page("Aucun résultat")?,
            "a" => {
                let details = data
                    .iter()
                    .filter(|e| (!actions || e.user_action) && matches(e, &query, status))
                    .map(|e| {
                        let d = crate::diagnostics::activity(&e.event, e.success);
                        format!(
                            "{}\n  {} · {}",
                            e.summary,
                            crate::state::text(&d["explanation"]),
                            crate::state::text(&d["next"])
                        )
                    })
                    .collect::<Vec<_>>();
                crate::show_pages(&details.join("\n"))?
            }
            "e" => page(&export(&rows)?)?,
            "r" => (count, data) = audit::entries(usize::MAX)?,
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filter_by_status() {
        let e = audit::Entry {
            summary: "Démo · échec".into(),
            success: Some(true),
            user_action: false,
            ..Default::default()
        };
        assert!(!matches(&e, "", Some(false)));
        assert!(matches(&e, "démo", Some(true)));
        assert!(!matches(&e, "absent", None));
    }
}
