use crate::{
    ask, audit, bundled, guard,
    state::{self, app, location, text, Profile},
    support::*,
    term::*,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};
pub fn scripts() -> PathBuf {
    location("ECLIPSE_SCRIPTS_HOME", app().join("scripts"))
}
pub fn jobs() -> PathBuf {
    location("ECLIPSE_AUTOMATION_HOME", app().join("automation")).join("jobs.json")
}
fn valid(s: &str) -> bool {
    s.len() <= 96
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn registry() -> PathBuf {
    scripts().join("registry.json")
}
pub fn names() -> R<Vec<String>> {
    let mut names = bundled::SCRIPTS
        .iter()
        .map(|(n, _)| n.split('.').next().unwrap().to_string())
        .collect::<Vec<_>>();
    for item in load(&registry(), json!([]))?
        .as_array()
        .ok_or_else(|| err("Scripts"))?
    {
        let name = text(&item["name"]);
        require(
            valid(name) && !names.iter().any(|n| n == name),
            "Nom de script invalide ou en double",
        )?;
        names.push(name.to_string());
    }
    names.sort();
    names.dedup();
    Ok(names)
}
fn source(name: &str) -> R<(String, Vec<u8>, bool)> {
    require(valid(name), "Valeur incorrecte · nom de script")?;
    let reg = load(&registry(), json!([]))?;
    let rows = reg.as_array().ok_or_else(|| err("Registre de scripts"))?;
    let mut matches = rows.iter().filter(|x| x["name"] == name);
    if let Some(v) = matches.next() {
        require(
            matches.next().is_none() && !bundled_name(name),
            "Nom de script réservé ou en double",
        )?;
        let p = scripts().join(text(&v["path"]));
        require(
            p.canonicalize()? == p && p.starts_with(scripts().join("files")),
            "Chemin de script externe",
        )?;
        let data = state::bytes(&p)?;
        require(
            v["sha256"] == state::digest(&data),
            "Script modifié ou sans empreinte · vérifier et réenregistrer le script",
        )?;
        return Ok((
            p.file_name().unwrap().to_string_lossy().to_string(),
            data,
            v["dry_run_required"] == true,
        ));
    }
    let (file, data) = bundled::SCRIPTS
        .iter()
        .find(|(n, _)| n.split('.').next() == Some(name))
        .ok_or_else(|| err("Script introuvable"))?;
    Ok((file.to_string(), data.to_vec(), false))
}
fn bundled_name(name: &str) -> bool {
    bundled::SCRIPTS
        .iter()
        .any(|(file, _)| file.split('.').next() == Some(name))
}
pub fn script(name: &str, args: &[String], run_it: bool) -> R<String> {
    let (file, body, dry) = source(name)?;
    let imported = !bundled_name(name);
    let scope = if imported {
        "Importé · dossier de travail et HOME temporaires · réseau interdit · isolation macOS requise"
    } else {
        "Intégré · accès aux fichiers de ton compte"
    };
    let preview = format!(
        "{scope}\n{} · {}\n{}\n{}",
        file,
        state::digest(&body),
        serde_json::to_string(args)?,
        String::from_utf8_lossy(&body)
    );
    if !run_it {
        return Ok(preview);
    }
    require(
        std::str::from_utf8(&body).is_ok()
            && preview.lines().count() <= 5000
            && preview
                .lines()
                .all(|line| safe(&line.replace('\t', "    ")) == line.replace('\t', "    ")),
        "Aperçu incomplet ou caractères masqués · exécution refusée",
    )?;
    let explicit_trial = args.iter().any(|a| a == "--dry-run");
    require(
        !explicit_trial
            || !args
                .iter()
                .any(|a| matches!(a.as_str(), "--apply" | "--yes")),
        "Simulation incompatible avec --apply ou --yes",
    )?;
    crate::display_pages(&preview.replace('\t', "    "), true)?;
    confirm(name)?;
    guard::unlock(
        crate::authorization::Operation::Script,
        &format!("Execute {name}"),
    )?;
    let execute = |test: bool| -> R<String> {
        if imported {
            let (current_file, current_body, current_dry) = source(name)?;
            require(
                current_file == file && current_body == body && current_dry == dry,
                "Script changé depuis l’aperçu",
            )?;
        }
        let mode = if test { "Simulation" } else { "Exécution" };
        crate::execution::run(
            "script",
            &format!("{mode} · {name}"),
            json!({"origin":"interactive","name":name,"sha256":state::digest(&body),"preview":test,"mode":mode}),
            |trace| {
                crate::script_run::execute_traced(&file, &body, args, imported, test, Some(trace))
            },
        )
    };
    if (dry || preview.contains("dry-run-required: true")) && !explicit_trial {
        let output = execute(true)?;
        require(
            output.lines().count() <= 5000 && output.lines().all(|l| safe(l) == l),
            "Simulation incomplète ou caractères masqués",
        )?;
        crate::display_pages(&output, true)?;
        confirm("RUN")?;
    }
    execute(explicit_trial)
}
pub fn scripts_menu() -> R {
    let names = names()?;
    let mut m: Menu = names
        .iter()
        .enumerate()
        .map(|(i, n)| ((i + 1).to_string(), n.clone()))
        .collect();
    m.extend(entries(&[
        ("a", "Importer une copie"),
        ("d", "Retirer du registre"),
        ("0", "Retour"),
    ]));
    let key = select(&m)?;
    if key == "a" || key == "d" {
        let name = ask("Nom du script")?;
        require(valid(&name), "Nom")?;
        let file = registry();
        let _lock = lock(&file)?;
        let mut reg = load(&file, json!([]))?;
        let rows = reg.as_array_mut().ok_or_else(|| err("Scripts"))?;
        if key == "a" {
            require(!names.contains(&name), "Déjà enregistré")?;
            let src = path(&ask("Chemin absolu du fichier source")?)?;
            let body = state::bytes(&src)?;
            crate::script_run::interpreter(src.to_str().ok_or_else(|| err("Chemin non UTF-8"))?)?;
            let dest = format!(
                "files/{name}-{}.{}",
                &state::digest(&body)[..12],
                src.extension().unwrap().to_string_lossy()
            );
            guard::unlock(
                crate::authorization::Operation::Registry,
                "Enregistrer le script local",
            )?;
            write(&scripts().join(&dest), &body)?;
            rows.push(json!({"name":name,"path":dest,"added_at":now(),"sha256":state::digest(&body),"description":ask("Description")?}));
        } else {
            confirm(&name)?;
            guard::unlock(
                crate::authorization::Operation::Registry,
                "Retirer le script du registre",
            )?;
            rows.retain(|v| v["name"] != name);
        }
        return audit::logged(
            "scripts",
            json!({"origin":"interactive","name":name}),
            || save(&file, &reg),
        );
    }
    if let Some(name) = key
        .parse::<usize>()
        .ok()
        .and_then(|i| i.checked_sub(1))
        .and_then(|i| names.get(i))
    {
        let input = ask("Arguments en tableau JSON · Entrée pour aucun")?;
        let args: Vec<String> = if input.is_empty() {
            vec![]
        } else {
            serde_json::from_str(&input)?
        };
        if crate::desktop::active() {
            match select(&entries(&[
                ("r", "Exécuter après lecture et confirmation"),
                ("v", "Afficher le code sans exécuter"),
                ("0", "Annuler"),
            ]))?
            .as_str()
            {
                "r" => {
                    script(name, &args, true)?;
                }
                "v" => {
                    crate::desktop::note("Aperçu uniquement · aucune exécution");
                    crate::desktop::line(&script(name, &args, false)?);
                }
                _ => crate::desktop::note("Aucune exécution"),
            }
        } else {
            let run = ask("r exécuter après aperçu · Entrée pour consulter")? == "r";
            page(&script(name, &args, run)?)?;
        }
    }
    Ok(())
}
pub fn plugins() -> R {
    let root = location("ECLIPSE_PLUGINS_HOME", app().join("plugins"));
    let mut items = BTreeMap::new();
    for s in bundled::PLUGINS {
        let v: Value = serde_json::from_str(s)?;
        items.insert(text(&v["name"]).to_string(), v);
    }
    if root.try_exists()? {
        for e in fs::read_dir(&root)?.take(200) {
            let e = e?;
            if e.file_type()?.is_dir() {
                let p = e.path().join("plugin.json");
                if p.try_exists()? {
                    let v = state::json(&p)?;
                    let n = text(&v["name"]);
                    require(
                        valid(n) && e.file_name() == std::ffi::OsStr::new(n),
                        "Valeur incorrecte · nom d’extension",
                    )?;
                    items.insert(n.into(), v);
                }
            }
        }
    }
    let mut m: Menu = items
        .iter()
        .map(|(n, v)| {
            (
                n.clone(),
                format!(
                    "{} · {}",
                    if v["enabled"] == false { "off" } else { "on" },
                    text(&v["description"])
                ),
            )
        })
        .collect();
    m.extend(entries(&[
        ("+", "Créer une fiche d’extension"),
        ("0", "Retour"),
    ]));
    let key = select(&m)?;
    let (n, v) = if key == "+" {
        let n = ask("Nom")?;
        require(
            valid(&n) && !items.contains_key(&n),
            "Nom déjà pris ou incorrect",
        )?;
        (
            n.clone(),
            json!({"name":n,"enabled":false,"description":ask("Description")?}),
        )
    } else if let Some(mut item) = items.remove(&key) {
        item["enabled"] = json!(item["enabled"] == false);
        (key, item)
    } else {
        return Ok(());
    };
    confirm(&n)?;
    guard::unlock(
        crate::authorization::Operation::Extension,
        "Modifier le manifeste de l’extension",
    )?;
    audit::logged("plugin", json!({"origin":"interactive","name":n}), || {
        save(&root.join(n).join("plugin.json"), &v)
    })
}
fn scheduled(v: &Value) -> R<String> {
    let args: Vec<String> = serde_json::from_value(v["command"].clone())?;
    let a: Vec<_> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["infra", op, name, "--revision", rev] => {
            let p = state::profiles()?
                .into_iter()
                .find(|x| x.name == *name && x.tag == *rev)
                .ok_or_else(|| err("Révision modifiée"))?;
            let operation = match *op {
                "status" => "probe",
                "containers" => "list",
                "backup" => "backup",
                "volumes" => "volumes",
                _ => return Err(err("Action planifiée refusée")),
            };
            require(
                crate::authorization::autonomous(
                    p.raw["role"].as_str().unwrap_or("monitor"),
                    operation,
                ),
                "Action planifiée refusée",
            )?;
            match *op {
                "status" => crate::network::scheduled_status(&p),
                "volumes" => crate::network::request(&p, "volumes", &[]),
                "containers" => crate::network::request(&p, "list", &[]),
                "backup" if p.raw["role"] == "backup" => crate::network::request(&p, "backup", &[]),
                _ => Err(err("Action planifiée refusée")),
            }
        }
        ["security", "scan"] | ["security", "scan", "--json"] => {
            Ok(crate::security::summary(&crate::security::scan(false)?))
        }
        ["status"] => crate::local::measure(),
        ["restore-test"] => crate::vault::restore_test(),
        ["verify-backup", name, rev] => {
            let p = state::profiles()?
                .into_iter()
                .find(|p| p.name == *name && p.tag == *rev && p.raw["role"] == "backup")
                .ok_or_else(|| err("Profil de sauvegarde modifié"))?;
            crate::vault::check_latest(&p)
        }
        ["scripts", "run", n, "--dry-run"] => {
            script(n, &[], false).map(|_| format!("Aperçu de {n} vérifié · aucun script exécuté."))
        }
        _ => Err(err("Tâche non approuvée ou interactive")),
    }
}
fn outcome(v: &mut Value, success: bool, at: &str) {
    if v["last_success_at"].is_null() && v["last_returncode"] == 0 {
        v["last_success_at"] = v["last_run_at"].clone();
    }
    let failures = v["failures"].as_u64().unwrap_or(0);
    if success {
        v["last_success_at"] = json!(at);
    }
    v["failures"] = json!(if success { 0 } else { failures % 3 + 1 });
    v["last_attempt_at"] = json!(at);
    v["last_run_at"] = json!(at);
    v["last_returncode"] = json!(i32::from(!success));
}

pub fn remaining(v: &Value) -> Option<i64> {
    let every = match text(&v["every"]) {
        "hour" => 3600,
        "day" => 86400,
        "week" => 604800,
        _ => return None,
    };
    let delay = match v["failures"].as_u64() {
        Some(1) => 300,
        Some(2) => 900,
        _ => every,
    };
    let attempt = v.get("last_attempt_at").unwrap_or(&v["last_run_at"]);
    if v["enabled"] != true {
        return None;
    }
    if attempt.is_null() {
        Some(0)
    } else {
        Some(delay - state::age(attempt)?)
    }
}
pub(crate) fn due(v: &Value) -> bool {
    remaining(v).is_some_and(|s| s <= 0)
}
fn plan(rows: &[Value]) -> R<Vec<(usize, Option<usize>)>> {
    let mut ids = BTreeMap::new();
    for (i, v) in rows.iter().enumerate() {
        let name = text(&v["name"]);
        require(
            valid(name) && ids.insert(name, i).is_none(),
            "Nom de tâche invalide ou en double",
        )?;
        require(
            v["min_free_mib"].is_null()
                || v["min_free_mib"]
                    .as_u64()
                    .is_some_and(|n| n <= u64::MAX / 1048576),
            "Seuil de stockage invalide",
        )?;
    }
    let mut deps = vec![None; rows.len()];
    let mut children = vec![Vec::new(); rows.len()];
    let mut ready = std::collections::VecDeque::new();
    for (i, v) in rows.iter().enumerate() {
        if v["after"].is_null() {
            ready.push_back(i);
            continue;
        }
        let parent = *ids
            .get(text(&v["after"]))
            .ok_or_else(|| err("Dépendance inconnue"))?;
        deps[i] = Some(parent);
        children[parent].push(i);
    }
    let mut order = Vec::new();
    while let Some(i) = ready.pop_front() {
        order.push((i, deps[i]));
        ready.extend(children[i].iter().copied());
    }
    require(order.len() == rows.len(), "Cycle dans les dépendances")?;
    Ok(order)
}
fn condition(v: &Value, parent_ok: bool) -> R<Option<&'static str>> {
    if !parent_ok {
        return Ok(Some("prérequis non satisfait"));
    }
    let min = v["min_free_mib"].as_u64().unwrap_or_default();
    if min > 0 && fs2::available_space(state::home())? / 1048576 < min {
        return Ok(Some("espace disponible insuffisant sur le Mac"));
    }
    Ok(None)
}
pub fn preview_due() -> R<String> {
    execute(None, true)
}
pub fn run_jobs(name: Option<&str>) -> R<String> {
    execute(name, false)
}
fn job_details(v: &Value, manual: bool) -> Value {
    let cmd = &v["command"];
    let (action, profile) = match text(&cmd[0]) {
        "infra" => (
            match text(&cmd[1]) {
                "status" => "Relevé distant",
                "volumes" => "Volumes",
                "containers" => "Conteneurs",
                "backup" => "Sauvegarde distante",
                _ => "Opération non reconnue",
            },
            cmd[2].as_str(),
        ),
        "verify-backup" => ("Vérification de sauvegarde", cmd[1].as_str()),
        "restore-test" => ("Essai de restauration", None),
        "status" => ("Relevé système du Mac", None),
        "security" => ("Analyse de sécurité", None),
        "scripts" => ("Aperçu sans exécution", None),
        _ => ("Commande non reconnue", None),
    };
    let revision = match text(&cmd[0]) {
        "infra" => cmd[4].as_str(),
        "verify-backup" => cmd[2].as_str(),
        _ => None,
    };
    json!({"job":text(&v["name"]),"revision":revision,"action":action,"profile":profile.filter(|s|valid(s)),"origin":if manual{"interactive"}else{"scheduler"},"mode":if manual{"Manuel"}else{"Planifié"}})
}
fn execute(name: Option<&str>, preview: bool) -> R<String> {
    let file = jobs();
    let _guard = if preview { None } else { Some(lock(&file)?) };
    let mut items = load(&file, json!([]))?;
    let agent = std::env::args_os()
        .nth(1)
        .is_some_and(|s| s == "--scheduled-tick");
    let rows = items.as_array().ok_or_else(|| err("Registre invalide"))?;
    let order = plan(rows)?;
    let mut success = vec![false; rows.len()];
    let mut lines = Vec::new();
    let mut errors = false;
    for (i, parent) in order {
        let v = &mut items[i];
        let parent_ok = parent.is_none_or(|p| success[p]);
        if !name.map_or_else(|| due(v), |n| v["name"] == n) {
            success[i] = parent_ok && v["enabled"] == true && v["last_returncode"] == 0 && !due(v);
            continue;
        }
        let label = text(&v["name"]).to_owned();
        let mut details = job_details(v, name.is_some() || crate::desktop::active());
        if let Some(reason) = condition(v, parent_ok)? {
            if !preview {
                details["reason"] = json!(reason);
                audit::record("job-skipped", false, details)?;
                crate::desktop::receipt(&format!("{label} · en attente · {reason}"));
            }
            lines.push(format!("{label} · en attente · {reason}"));
            continue;
        }
        if preview {
            success[i] = true;
            lines.push(label);
            continue;
        }
        crate::work::check()?;
        if agent {
            crate::scheduler::still_enabled()?;
        }
        require(
            load(&file, json!(null))? == items,
            "Registre modifié, relire les tâches",
        )?;
        let title = format!("{} · {}", label, text(&details["action"]));
        let result = crate::execution::run("job", &title, details, |_| scheduled(&items[i]));
        require(
            load(&file, json!(null))? == items,
            "Registre modifié pendant la tâche. Vérifier le journal avant de relancer",
        )?;
        let v = &mut items[i];
        success[i] = result.is_ok();
        errors |= result.is_err();
        outcome(v, success[i], &now());
        lines.push(format!(
            "{label} · {}",
            if success[i] { "OK" } else { "échec" }
        ));
        save(&file, &items)?;
    }
    let out = lines.join("\n");
    if errors {
        crate::dashboard::notify(
            crate::notices::Priority::Error,
            "Une ou plusieurs tâches ont échoué.",
        );
        return Err(err(&out));
    }
    Ok(out)
}
fn belongs(v: &Value, p: &Profile) -> bool {
    let cmd = &v["command"];
    (cmd[0] == "infra" && cmd[2] == p.name) || (cmd[0] == "verify-backup" && cmd[1] == p.name)
}
fn show_jobs(name: Option<&str>) -> R {
    let output = run_jobs(name)?;
    if crate::desktop::active() {
        if output.is_empty() {
            crate::desktop::note("Aucune tâche à exécuter");
        } else {
            crate::desktop::line(&output);
        }
        Ok(())
    } else {
        page(&output)
    }
}
pub fn automations(profile: Option<&Profile>) -> R {
    let file = jobs();
    let initial = load(&file, json!([]))?;
    let mut items = initial.clone();
    let rows = items.as_array_mut().ok_or_else(|| err("Registry"))?;
    let mut m: Menu = rows
        .iter()
        .enumerate()
        .filter(|(_, v)| profile.is_none_or(|p| belongs(v, p)))
        .map(|(i, v)| {
            (
                (i + 1).to_string(),
                format!(
                    "{} · {} · {} · {}",
                    text(&v["name"]),
                    text(&v["every"]),
                    if v["enabled"] == true { "on" } else { "off" },
                    v["command"]
                ),
            )
        })
        .collect();
    if profile.is_none() {
        m.push(("l".into(), "Planification macOS".into()));
    }
    m.extend(entries(&[
        ("a", "Ajouter"),
        ("r", "Exécuter les tâches échues de tous les profils"),
        ("0", "Retour"),
    ]));
    let k = select(&m)?;
    if k == "0" {
        return Ok(());
    }
    if k == "l" && profile.is_none() {
        return crate::scheduler::menu();
    }
    if k == "r" {
        confirm("RUN DUE")?;
        return show_jobs(None);
    }
    if k == "a" {
        let name = ask("Nom unique de la tâche")?;
        require(
            valid(&name) && !rows.iter().any(|v| v["name"] == name),
            "Valeur incorrecte · nom",
        )?;
        let every = ask("Fréquence · hour (heure), day (jour), week (semaine)")?;
        require(
            matches!(every.as_str(), "hour" | "day" | "week"),
            "Interval",
        )?;
        let command = if let Some(p) = profile {
            let action = ask("status / volumes / containers / backup / verify-backup")?;
            require(
                matches!(action.as_str(), "status" | "volumes")
                    || (action == "containers"
                        && matches!(text(&p.raw["role"]), "operator" | "admin"))
                    || (matches!(action.as_str(), "backup" | "verify-backup")
                        && p.raw["role"] == "backup"
                        && p.raw["folder"].as_str().is_some_and(|s| !s.is_empty())),
                "Valeur incorrecte · action planifiée",
            )?;
            if action == "verify-backup" {
                json!(["verify-backup", p.name, p.tag])
            } else {
                json!(["infra", action, p.name, "--revision", p.tag])
            }
        } else {
            match ask("scan / status / restore-test (essai de restauration)")?.as_str() {
                "restore-test" => json!(["restore-test"]),
                "scan" => json!(["security", "scan", "--json"]),
                "status" => json!(["status"]),
                _ => return Err(err("Tâche non prise en charge")),
            }
        };
        rows.push(
            json!({"name":name,"every":every,"enabled":true,"command":command,"created_at":now()}),
        );
    } else {
        let i = k
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .filter(|n| *n < rows.len())
            .ok_or_else(|| err("Selection"))?;
        let v = &mut rows[i];
        require(
            v.is_object() && profile.is_none_or(|p| belongs(v, p)),
            "Valeur incorrecte · tâche",
        )?;
        let n = text(&v["name"]).to_owned();
        confirm(&n)?;
        match ask("run (lancer), on, off, rules (conditions), remove (supprimer)")?.as_str() {
            "run" => return show_jobs(Some(&n)),
            "rules" => {
                ui_line!(
                    "Prérequis actuel {} · minimum {} Mio",
                    safe(text(&v["after"])),
                    v["min_free_mib"].as_u64().unwrap_or_default()
                );
                let dep = ask("Nom du prérequis · - pour aucun")?;
                require(dep == "-" || valid(&dep), "Prérequis invalide")?;
                let min = ask("Espace libre minimal sur le Mac en Mio · 0 sans seuil")?
                    .parse::<u64>()
                    .map_err(|_| err("Seuil invalide"))?;
                v["after"] = if dep == "-" { Value::Null } else { json!(dep) };
                v["min_free_mib"] = json!(min);
            }
            "on" => v["enabled"] = json!(true),
            "off" => v["enabled"] = json!(false),
            "remove" => {
                rows.remove(i);
            }
            _ => return Ok(()),
        }
    }
    plan(rows)?;
    guard::unlock(
        crate::authorization::Operation::Schedule,
        "Modifier la planification",
    )?;
    let _l = lock(&file)?;
    require(
        load(&file, json!([]))? == initial,
        "Modification simultanée",
    )?;
    audit::interactive("automation", || save(&file, &items))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dependency_order() {
        let mut rows = vec![json!({"name":"b","after":"a"}), json!({"name":"a"})];
        assert_eq!(plan(&rows).unwrap(), [(1, None), (0, Some(1))]);
        assert!(condition(&rows[0], false).unwrap().is_some());
        rows[1]["after"] = json!("b");
        assert!(plan(&rows).is_err());
        rows[1]["after"] = json!("missing");
        assert!(plan(&rows).is_err());
        rows[1]["after"] = Value::Null;
        rows[1]["min_free_mib"] = json!(-1);
        assert!(plan(&rows).is_err());
    }
    #[test]
    fn disabled_jobs() {
        assert!(!due(&json!({"every":"hour","enabled":false})));
        assert!(!due(&json!({"every":"invalid","enabled":true})));
        assert!(due(&json!({"every":"day","enabled":true})));
    }
    #[test]
    fn retry_window() {
        let stamp =
            |mins| (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(mins)).to_string();
        let mut job =
            json!({"every":"day","enabled":true,"last_run_at":stamp(1500),"last_returncode":0});
        let previous = job["last_run_at"].clone();
        assert!(due(&job));
        outcome(&mut job, false, &stamp(6));
        assert!(due(&job));
        outcome(&mut job, false, &stamp(6));
        assert!(!due(&job));
        outcome(&mut job, false, &stamp(20));
        assert!(!due(&job));
        assert_eq!(job["last_success_at"], previous);
        outcome(&mut job, true, &now());
        assert_eq!(job["failures"], 0);
        assert_eq!(job["last_success_at"], job["last_attempt_at"]);
        assert!(!due(&job));
    }
    #[test]
    fn restricted_tasks() {
        for v in [
            json!(["automation", "run-due"]),
            json!(["sh", "-c", "true"]),
            json!(["infra", "backup", "demo"]),
            json!(["scripts", "run", "unknown"]),
        ] {
            assert!(scheduled(&json!({"command":v})).is_err());
        }
    }
}
