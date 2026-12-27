//! Read-only category views. Never dispatch an action from a focus event.
use super::*;
use crate::{audit, doctor, health, preferences, queue, security, vault};

fn rows(lines: Vec<String>, empty: &str) -> String {
    if lines.is_empty() {
        empty.into()
    } else {
        lines.join("\n")
    }
}

fn metrics(v: &View, live: bool) -> String {
    let mut text = if v.stamp.is_empty() {
        "Aucun relevé enregistré.".into()
    } else {
        format!("Dernier relevé du Mac · {}", v.stamp)
    };
    for (name, (value, plot)) in ["CPU", "RAM", "Disque"].iter().zip(&v.metrics) {
        text.push_str(&format!("\n{name:7} {value:>4}   {plot}"));
    }
    text.push_str(if live {
        "\n\nEntrée démarre la supervision locale. Les sondes distantes restent désactivées."
    } else {
        "\n\nOuvrir pour mesurer le Mac, changer de machine ou régler la période."
    });
    text
}

fn read(key: &str, v: &View) -> R<String> {
    let body = match key {
        "7" => health::overview(),
        "p" | "l" => metrics(v, key == "l"),
        "i" => rows(
            state::profiles()?.into_iter().map(|p| format!("{} · {}", p.name, p.state)).collect(),
            "Aucune machine enregistrée. Ouvrir pour gérer les profils VPS et NAS.",
        ),
        "2" => {
            let (stamp, lines) = security::alert_lines()?;
            format!("{stamp}\n{} éléments à examiner\n{}", lines.len(), lines.join("\n"))
        }
        "n" => rows(notices::lines("all")?, "Aucune notification locale."),
        "j" => {
            let (n, events) = audit::entries(30)?;
            let recent = events.iter().rev().map(|e| e.summary.as_str()).collect::<Vec<_>>();
            format!("{n} événements vérifiés\n{}", recent.join("\n"))
        }
        "q" => queue::overview()?,
        "4" => rows(state::records("automations")?, "Aucune automatisation enregistrée."),
        "5" => format!("Aperçu non vérifié\n{}", rows(state::records("logs")?, "Aucun événement local.")),
        "b" => vault::calendar()?,
        "1" => {
            let report = security::latest().map(|v| security::summary(&v)).unwrap_or_else(|e|e.to_string());
            format!("Entrée lance une nouvelle analyse du Mac.\n\n{report}")
        }
        "3" => format!("Entrée crée une copie chiffrée vérifiée. Après la première copie, crée un kit de secours avec eclipse --local-kit.\n\n{}", vault::calendar()?),
        "6" => format!(
            "Espace disponible · {} Mio\n\nOuvrir pour mesurer les caches, consulter les recommandations ou gérer les sauvegardes.",
            fs2::available_space(state::home())? / 1048576
        ),
        "v" => concat!(
            "Entrée teste la restauration d’un fichier témoin temporaire.\n",
            "Les archives personnelles ne sont pas vérifiées par cet essai."
        ).into(),
        "t" => crate::admin::tool_actions().into_iter()
            .map(|(k, label)| format!("[{k}] {label}")).collect::<Vec<_>>().join("\n"),
        "/" => concat!(
            "Rechercher dans les commandes, scripts, machines, fichiers locaux et événements vérifiés.\n\n",
            "Entrée ouvre le champ de recherche."
        ).into(),
        "f" => rows(state::favorites()?.into_iter().map(|f| f.label).collect(), "Aucun favori enregistré."),
        "d" => doctor::report(),
        "k" | "c" => {
            let options = if key == "k" {
                "Apparence · Raccourcis · Profils · Export · Import · Diagnostic"
            } else {
                "Éclipse · Terminal · Crépuscule · Océan · Ambre\nCouleurs personnalisées · Panneaux · Disposition"
            };
            format!("{}\n\n{options}", preferences::describe(&preferences::current()))
        }
        "r" => "Relire les mesures, les panneaux et les données locales.".into(),
        "0" => "Entrée ferme Éclipse et rend la main au terminal.".into(),
        _ => "Entrée ouvre ce favori.".into(),
    };
    Ok(body)
}

pub(super) fn focus(screen: &mut Screen, menu: &Menu, v: &View) {
    let (key, label) = &menu[screen.selected];
    let heading = design::short(key).unwrap_or(label).to_uppercase();
    let text = read(key, v).unwrap_or_else(|e| e.to_string());
    let lines = text.lines().take(500).map(safe).collect::<Vec<_>>();
    screen.category = Some((safe(&heading), lines.join("\n")));
    screen.scroll = 0;
}
