use crate::{
    ask, audit, guard,
    state::{self, app, home, text},
    support::*,
    term::*,
};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::MetadataExt, path::PathBuf};
fn reports() -> PathBuf {
    app().join("security-reports")
}
fn report_paths() -> R<impl Iterator<Item = R<(std::time::SystemTime, PathBuf)>>> {
    let dir = reports();
    private(&dir)?;
    Ok(fs::read_dir(dir)?.filter_map(|entry| {
        let file = match entry {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        if file.path().extension().is_none_or(|s| s != "json") {
            return None;
        }
        match file.file_type() {
            Ok(kind) if kind.is_file() => Some(
                file.metadata()
                    .and_then(|m| m.modified())
                    .map(|date| (date, file.path())),
            ),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
        }
    }))
}
fn list() -> R<Vec<PathBuf>> {
    if !reports().try_exists()? {
        return Ok(Vec::new());
    }
    let mut files = report_paths()?.collect::<R<Vec<_>>>()?;
    files.sort_unstable_by(|a, b| b.cmp(a));
    Ok(files.into_iter().map(|(_, p)| p).collect())
}
fn history() -> R<Vec<Value>> {
    let mut v = crate::adaptive::scans(20)?;
    for path in list()?.into_iter().take(40) {
        v.push(state::json(&path)?)
    }
    Ok(v)
}
pub(crate) fn latest() -> R<Value> {
    if let Some(v) = crate::adaptive::scans(1)?.pop() {
        return Ok(v);
    }
    let file = list()?
        .into_iter()
        .next()
        .ok_or_else(|| err("Lancer d’abord une analyse"))?;
    state::json(&file)
}
fn finding(id: &str, title: &str, level: &str, info: &str, fix: &str) -> Value {
    json!({"id":id,"title":safe(title),"level":level,"detail":safe(info.trim_end()),"remediation":fix})
}
struct Scan {
    checks: Value,
    findings: Vec<Value>,
    requested: Vec<&'static str>,
}
impl Scan {
    fn system(&mut self, deep: bool) -> R<usize> {
        let Self {
            checks,
            findings,
            requested,
        } = self;
        let firewall = "/usr/libexec/ApplicationFirewall/socketfilterfw";
        let probes: &[(&str, &str, &[&str], &str, &str)] = &[
            (
                "filevault",
                "/usr/bin/fdesetup",
                &["status"],
                "filevault is on",
                "Vérifier le chiffrement du disque",
            ),
            (
                "sip",
                "/usr/bin/csrutil",
                &["status"],
                "status: enabled",
                "Vérifier la protection de l’intégrité du système",
            ),
            (
                "gatekeeper",
                "/usr/sbin/spctl",
                &["--status"],
                "assessments enabled",
                "Vérifier les réglages de sécurité des applications",
            ),
            (
                "firewall",
                firewall,
                &["--getglobalstate"],
                "firewall is enabled",
                "Vérifier les réglages du pare-feu",
            ),
            (
                "stealth",
                firewall,
                &["--getstealthmode"],
                "enabled",
                "Vérifier le mode furtif du pare-feu",
            ),
            (
                "sharing",
                "/usr/sbin/systemsetup",
                &["-getremotelogin"],
                "remote login: off",
                "Vérifier les accès distants",
            ),
            (
                "updates",
                "/usr/sbin/softwareupdate",
                &["--schedule"],
                "check is on",
                "Vérifier les mises à jour automatiques",
            ),
            (
                "network",
                "/usr/sbin/lsof",
                &["-nP", "-iTCP", "-sTCP:LISTEN"],
                "",
                "Examiner les processus en écoute",
            ),
            (
                "services",
                "/bin/launchctl",
                &["list"],
                "",
                "Examiner les services",
            ),
            (
                "processes",
                "/bin/ps",
                &["-axo", "pid=,pcpu=,rss=,comm="],
                "",
                "Examiner les emplacements d’exécution inhabituels",
            ),
            (
                "docker",
                "/usr/local/bin/docker",
                &["info", "--format", "{{json .SecurityOptions}}"],
                "name=rootless",
                "Vérifier les privilèges du service",
            ),
            (
                "available-updates",
                "/usr/sbin/softwareupdate",
                &["--list"],
                "no new software",
                "Examiner les mises à jour disponibles",
            ),
        ];
        for &(name, exe, args, expected, fix) in probes {
            if name == "available-updates" && !deep {
                continue;
            }
            crate::work::progress(requested.len(), probes.len() + 3 - usize::from(!deep), name)?;
            requested.push(name);
            let id = format!("mac.{name}.enabled");
            let result = if name == "docker" {
                crate::inspection::docker_security()
            } else {
                run(exe, args)
            };
            match result {
                Err(_) => {
                    checks[name] = json!({"status":"unavailable"});
                    findings.push(finding(
                        &id,
                        name,
                        "UNKNOWN",
                        "Indisponible ou droits insuffisants",
                        fix,
                    ));
                }
                Ok(data) => {
                    checks[name] = json!({"status":"completed"});
                    if !expected.is_empty() {
                        let normalized = data.to_lowercase();
                        let positive = if name == "stealth" {
                            matches!(
                                normalized.trim().trim_end_matches('.'),
                                "firewall stealth mode is on"
                                    | "firewall stealth mode is enabled"
                                    | "stealth mode enabled"
                            )
                        } else {
                            normalized.contains(expected)
                        };
                        let level = if positive && !normalized.contains("disabled") {
                            "OK"
                        } else {
                            "WARNING"
                        };
                        findings.push(finding(&id, name, level, &data, fix));
                    } else {
                        let mut count = 0;
                        for line in data
                            .lines()
                            .filter(|l| {
                                l.contains("/tmp/")
                                    || l.contains("/var/folders/")
                                    || l.contains("/Downloads/")
                                    || (name == "network" && l.contains("*:"))
                            })
                            .take(100)
                        {
                            count += 1;
                            findings.push(finding(
                                &format!("{id}.{count}"),
                                name,
                                if name == "network" {
                                    "REVIEW"
                                } else {
                                    "WARNING"
                                },
                                line,
                                fix,
                            ));
                        }
                        findings.push(finding(
                            &id,
                            name,
                            "INFO",
                            &format!("{} records · {count} to review", data.lines().count()),
                            fix,
                        ));
                    }
                }
            }
        }
        Ok(probes.len() + 3 - usize::from(!deep))
    }
    fn paths(&mut self, total: usize) -> R {
        let Self {
            checks,
            findings,
            requested,
        } = self;
        for (name, roots) in [
            (
                "filesystem",
                vec![
                    home().join(".ssh"),
                    home().join(".zshrc"),
                    home().join(".zprofile"),
                    home().join(".bashrc"),
                    home().join(".bash_profile"),
                    app(),
                ],
            ),
            (
                "persistence",
                vec![
                    home().join("Library/LaunchAgents"),
                    "/Library/LaunchAgents".into(),
                    "/Library/LaunchDaemons".into(),
                ],
            ),
        ] {
            crate::work::progress(requested.len(), total, name)?;
            requested.push(name);
            let mut complete = true;
            for root in roots {
                if !root.try_exists().unwrap_or_else(|_| {
                    complete = false;
                    false
                }) {
                    continue;
                }
                for (idx, item) in walkdir::WalkDir::new(&root)
                    .max_depth(1)
                    .into_iter()
                    .enumerate()
                {
                    if idx >= 1000 || findings.len() > 1500 {
                        complete = false;
                        break;
                    }
                    let Ok(e) = item else {
                        complete = false;
                        continue;
                    };
                    let Ok(m) = e.path().symlink_metadata() else {
                        complete = false;
                        continue;
                    };
                    let label = e.path().display().to_string();
                    let mut reason = if m.is_symlink() {
                        "Lien non suivi"
                    } else if m.mode() & 0o022 != 0 {
                        "Modifiable par le groupe ou les autres utilisateurs"
                    } else {
                        ""
                    };
                    if name == "persistence" && m.is_file() && label.ends_with(".plist") {
                        match state::bytes(e.path()).and_then(|b| {
                            plist::Value::from_reader(std::io::Cursor::new(b))
                                .map_err(|_| err("plist"))
                        }) {
                            Ok(v) => {
                                let d = v.as_dictionary();
                                let program = d
                                    .and_then(|m| m.get("Program"))
                                    .and_then(|v| v.as_string())
                                    .or_else(|| {
                                        d?.get("ProgramArguments")?.as_array()?.first()?.as_string()
                                    })
                                    .unwrap_or("");
                                if ["/tmp/", "/private/tmp/", "/Users/Shared/", "/var/tmp/"]
                                    .iter()
                                    .any(|dir| program.starts_with(dir))
                                {
                                    reason = "Lancement depuis un chemin temporaire ou partagé";
                                }
                            }
                            Err(_) => {
                                complete = false;
                                reason = "Fichier plist illisible"
                            }
                        }
                    }
                    if !reason.is_empty() {
                        findings.push(finding(
                        name,
                        &label,
                        "WARNING",
                        reason,
                        "Vérifier le propriétaire, les droits et l’origine avant toute modification",
                    ));
                    }
                }
            }
            checks[name] = json!({"status":if complete{"completed"}else{"partial"}});
        }
        Ok(())
    }
}
pub fn scan(deep: bool) -> R<Value> {
    let mut scan = Scan {
        checks: json!({}),
        findings: Vec::new(),
        requested: Vec::new(),
    };
    let total = scan.system(deep)?;
    scan.paths(total)?;
    let Scan {
        mut requested,
        mut checks,
        mut findings,
    } = scan;
    requested.push("xprotect");
    let available =
        std::path::Path::new("/Library/Apple/System/Library/CoreServices/XProtect.bundle").exists();
    checks["xprotect"] = json!({"status":if available{"completed"}else{"unavailable"}});
    findings.push(finding(
        "xprotect",
        "XProtect",
        if available { "INFO" } else { "UNKNOWN" },
        "Présence du composant uniquement",
        "Vérifier les mises à jour du système",
    ));
    let report = json!({"created_at":now(),"findings":findings,"scan":{"revision":10,"deep":deep,"requested":requested,"checks":checks}});
    crate::work::progress(requested.len(), requested.len(), "Enregistrement")?;
    audit::logged("scan", json!({"deep":deep}), || {
        crate::adaptive::remember_scan(&report)
    })?;
    Ok(report)
}
pub fn summary(v: &Value) -> String {
    let mut out = format!(
        "{} · les contrôles indisponibles restent à vérifier\n",
        text(&v["created_at"])
    );
    for f in v["findings"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "[{}] {} · {}\n",
            text(&f["level"]),
            text(&f["title"]),
            text(&f["detail"])
        ));
        if !matches!(text(&f["level"]), "OK" | "INFO") {
            out.push_str(&format!(
                "  {}\n",
                text(&crate::diagnostics::finding(f)["explanation"])
            ));
            out.push_str(&format!("  → {}\n", text(&f["remediation"])));
        }
    }
    out
}
pub fn show(deep: bool) -> R {
    page(&summary(&scan(deep)?))
}
fn compare(old: &Value, new: &Value) -> R<String> {
    let a = &old["scan"];
    let b = &new["scan"];
    require(
        a["revision"].is_number()
            && a["deep"].is_boolean()
            && a["requested"].is_array()
            && ["revision", "deep", "requested"]
                .iter()
                .all(|k| a[*k] == b[*k]),
        "Analyses de périmètres différents",
    )?;
    let mut out = format!(
        "Référence {} → {}\n",
        text(&old["created_at"]),
        text(&new["created_at"])
    );
    let before = old["findings"]
        .as_array()
        .ok_or_else(|| err("Référence invalide"))?;
    let after = new["findings"]
        .as_array()
        .ok_or_else(|| err("Rapport invalide"))?;
    for key in a["requested"].as_array().unwrap() {
        let k = key.as_str().ok_or_else(|| err("Contrôle invalide"))?;
        if a["checks"][k]["status"] != "completed" || b["checks"][k]["status"] != "completed" {
            out.push_str(&format!("Non comparable · {k}\n"));
            continue;
        }
        let prefix = format!("mac.{k}.enabled");
        let numbered = format!("{prefix}.");
        let index = |rows: &[Value]| {
            let mut map = std::collections::BTreeMap::new();
            for (i, x) in rows.iter().enumerate() {
                let id = text(&x["id"]);
                if id == k || id == prefix || id.starts_with(&numbered) {
                    let detail = if id == prefix { "" } else { text(&x["detail"]) };
                    map.insert((text(&x["title"]).to_owned(), detail.to_owned()), i);
                }
            }
            map
        };
        let prior = index(before);
        let current = index(after);
        let mut changes = 0;
        for (src, dst, keys, others, label) in [
            (after, before, &current, &prior, "Nouveau"),
            (before, after, &prior, &current, "Absent du dernier relevé"),
        ] {
            for (key, i) in keys {
                let x = &src[*i];
                let same = others.get(key).map(|j| &dst[*j]);
                let title = text(&x["title"]);
                let level = text(&x["level"]);
                if let Some(y) = same {
                    if label == "Nouveau"
                        && (x["level"] != y["level"] || x["detail"] != y["detail"])
                    {
                        let tag = if level == "OK"
                            && matches!(text(&y["level"]), "WARNING" | "ERROR" | "CRITICAL")
                        {
                            "Corrigé"
                        } else {
                            "Modifié"
                        };
                        out.push_str(&format!(
                            "{tag} · {title} · {} → {level} · {} → {}\n",
                            text(&y["level"]),
                            text(&y["detail"]),
                            text(&x["detail"])
                        ));
                        changes += 1;
                    }
                } else {
                    out.push_str(&format!(
                        "{label} · {title} · {level} · {}\n",
                        text(&x["detail"])
                    ));
                    changes += 1;
                }
            }
        }
        if changes == 0 {
            out.push_str(&format!("Stable · {k}\n"));
        }
    }
    Ok(out)
}
fn baseline_diff() -> R {
    let mut old = crate::adaptive::comparison(None)?;
    if old.is_null() {
        old = state::json(&app().join("security-baseline.json"))?;
    }
    page(&compare(&old, &latest()?)?)
}
pub(crate) fn alert_lines() -> R<(String, Vec<String>)> {
    let mut lines = Vec::new();
    let stamp;
    match latest() {
        Ok(v) => {
            stamp = format!("Analyse du {}", safe(text(&v["created_at"])));
            for f in v["findings"]
                .as_array()
                .ok_or_else(|| err("Rapport invalide"))?
            {
                if !matches!(text(&f["level"]), "OK" | "INFO") {
                    lines.push(format!(
                        "{} · {} · {}",
                        text(&f["level"]),
                        text(&f["title"]),
                        text(&f["remediation"])
                    ));
                }
            }
        }
        Err(e) => stamp = safe(&e.to_string()),
    }
    match crate::dashboard::incidents() {
        Ok(s) => lines.extend(s.lines().map(String::from)),
        Err(e) => lines.push(e.to_string()),
    }
    match load(&crate::tasks::jobs(), json!([])) {
        Ok(v) => {
            for job in v.as_array().into_iter().flatten() {
                if job["last_returncode"].as_i64().is_some_and(|x| x != 0) {
                    lines.push(format!(
                        "Tâche en échec · {} · {}",
                        text(&job["name"]),
                        text(&job["last_run_at"])
                    ))
                }
            }
        }
        Err(e) => lines.push(e.to_string()),
    }
    Ok((stamp, lines))
}
pub fn alerts() -> R {
    loop {
        header("CENTRE D’ALERTES");
        let (stamp, lines) = alert_lines()?;
        ui_line!("{stamp}");
        ui_line!("{} éléments à examiner", lines.len());
        for line in lines.iter().take(8) {
            ui_line!("{}", safe(line));
        }
        match select(&entries(&[
            ("1", "Toutes les alertes"),
            ("d", "Diagnostic et recommandations"),
            ("2", "Détail du dernier rapport"),
            ("3", "Comparer à la référence et suivre les corrections"),
            ("4", "Sécurité · analyser ou enregistrer une référence"),
            ("p", "Performances"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "d" => diagnostics()?,
            "1" => page(&lines.join("\n"))?,
            "2" => page(&summary(&latest()?))?,
            "3" => baseline_diff()?,
            "4" => menu()?,
            "p" => crate::dashboard::open()?,
            "0" => return Ok(()),
            _ => {}
        }
    }
}
fn secrets() -> R {
    let root = path(&ask("Dossier local à examiner")?)?;
    let mut found = Vec::new();
    let mut bytes = 0;
    for entry in walkdir::WalkDir::new(root)
        .max_depth(8)
        .into_iter()
        .take(5000)
        .flatten()
    {
        if !entry.file_type().is_file() || entry.metadata()?.len() > MB {
            continue;
        }
        let Ok(data) = state::bytes(entry.path()) else {
            continue;
        };
        bytes += data.len();
        if bytes > 64 * 1024 * 1024 {
            break;
        }
        if let Ok(s) = std::str::from_utf8(&data) {
            if [
                "PRIVATE KEY-----",
                "AWS_SECRET_ACCESS_KEY=",
                "OPENAI_API_KEY=",
                "GITHUB_TOKEN=",
                "DISCORD_TOKEN=",
            ]
            .iter()
            .any(|k| s.contains(k))
            {
                found.push(entry.path().display().to_string());
            }
        }
    }
    page(&format!(
        "Aperçu limité · {} résultats possibles · valeurs masquées\n{}",
        found.len(),
        found.join("\n")
    ))
}
const MB: u64 = 1048576;
pub fn menu() -> R {
    let policy = app().join("security-policy.json");
    loop {
        header("SÉCURITÉ // LOCAL");
        match select(&entries(&[
            ("1", "Analyse"),
            ("2", "Analyse approfondie et mises à jour"),
            ("3", "Rapports"),
            ("4", "Repère de diagnostic · sans validation de confiance"),
            ("5", "Comparer à la référence"),
            ("6", "Évaluer les règles"),
            ("7", "Secrets potentiels · chemins uniquement"),
            ("8", "Enregistrer le changement de mot de passe"),
            ("9", "Centre adaptatif · résumé filtré"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "0" => return Ok(()),
            "1" => show(false)?,
            "2" => show(true)?,
            "3" => {
                let files = history()?;
                let menu = files
                    .iter()
                    .enumerate()
                    .map(|(i, f)| ((i + 1).to_string(), safe(text(&f["created_at"]))))
                    .chain(entries(&[("0", "Retour")]))
                    .collect::<Menu>();
                if let Some(r) = select(&menu)?
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| i.checked_sub(1))
                    .and_then(|i| files.get(i))
                {
                    page(&summary(r))?
                }
            }
            "4" => {
                guard::unlock(
                    crate::authorization::Operation::Baseline,
                    "Enregistrer la référence de sécurité",
                )?;
                crate::adaptive::comparison(Some(&latest()?))?;
            }
            "5" => baseline_diff()?,
            "6" => {
                let v = latest()?;
                let cfg = load(
                    &policy,
                    json!({"required_checks":v["scan"]["requested"],"minimum_alert_level":"WARNING"}),
                )?;
                let mut out = String::new();
                for key in cfg["required_checks"]
                    .as_array()
                    .ok_or_else(|| err("Policy"))?
                {
                    let k = text(key);
                    if v["scan"]["checks"][k]["status"] != "completed" {
                        out.push_str(&format!("Incomplet · {k}\n"));
                    }
                }
                let ranks = ["OK", "INFO", "REVIEW", "WARNING", "ERROR", "CRITICAL"];
                let rank = |s: &str| ranks.iter().position(|x| *x == s).unwrap_or(5);
                for f in v["findings"].as_array().ok_or_else(|| err("Report"))? {
                    let id = text(&f["id"]);
                    if cfg["ignored_finding_ids"]
                        .as_array()
                        .is_some_and(|a| a.contains(&f["id"]))
                    {
                        continue;
                    }
                    let level = cfg["level_overrides"][id]
                        .as_str()
                        .unwrap_or(text(&f["level"]));
                    if level == "UNKNOWN"
                        || rank(level)
                            >= rank(cfg["minimum_alert_level"].as_str().unwrap_or("WARNING"))
                    {
                        out.push_str(&format!("{level} · {id}\n"));
                    }
                }
                page(&format!("Évaluation des règles\n{out}"))?;
            }
            "7" => secrets()?,
            "8" => {
                guard::unlock(
                    crate::authorization::Operation::PasswordState,
                    "Enregistrer le changement de mot de passe",
                )?;
                let p = state::location(
                    "ECLIPSE_SECURITY_STATE_PATH",
                    app().join("security-state.json"),
                );
                let mut v = load(&p, json!({}))?;
                require(v.is_object(), "State")?;
                v["passwords_changed_at"] = json!(now());
                save(&p, &v)?;
            }
            "9" => {
                page(&crate::adaptive::summary()?)?;
            }
            _ => {}
        }
    }
}

fn recommendations(report: &Value) -> R<Vec<String>> {
    let mut findings: Vec<_> = report["findings"]
        .as_array()
        .ok_or_else(|| err("Rapport invalide"))?
        .iter()
        .filter(|f| !matches!(text(&f["level"]), "OK" | "INFO"))
        .collect();
    findings.sort_by_key(|f| match text(&f["level"]) {
        "CRITICAL" => 0,
        "ERROR" => 1,
        "WARNING" => 2,
        _ => 3,
    });
    let mut rows = Vec::new();
    for f in findings {
        rows.push(format!(
            "[{}] {} · {}\n  → {}",
            text(&f["level"]),
            text(&f["title"]),
            text(&f["detail"]),
            text(&f["remediation"])
        ));
    }
    for key in report["scan"]["requested"].as_array().into_iter().flatten() {
        let name = text(key);
        if report["scan"]["checks"][name]["status"] != "completed" {
            rows.push(format!("À revérifier · {name} · contrôle incomplet, vérifier les autorisations et relancer l’analyse"));
        }
    }
    Ok(rows)
}

pub fn diagnostics() -> R {
    loop {
        header("DIAGNOSTIC ET CORRECTIONS");
        let paths = history()?;
        let Some(p) = paths.first() else {
            return page("Lancer une analyse du Mac avec 1 depuis l’accueil");
        };
        let report = p.clone();
        let rows = recommendations(&report)?;
        ui_line!(
            "{} · {} recommandations",
            safe(text(&report["created_at"])),
            rows.len()
        );
        for row in rows.iter().take(4) {
            for line in row.lines() {
                ui_line!("{}", safe(line));
            }
        }
        match select(&entries(&[
            ("1", "Toutes les recommandations par priorité"),
            ("2", "Évolution depuis la dernière analyse comparable"),
            ("3", "Suivi depuis la référence enregistrée"),
            ("4", "Analyser ou définir une référence"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "0" => return Ok(()),
            "1" if rows.is_empty() => page("Aucune recommandation dans ce rapport")?,
            "1" => page(&rows.join("\n"))?,
            "2" => {
                let mut found = None;
                for path in paths.iter().skip(1) {
                    let old = path.clone();
                    if let Ok(delta) = compare(&old, &report) {
                        found = Some(delta);
                        break;
                    }
                }
                page(
                    found
                        .as_deref()
                        .unwrap_or("Aucune analyse antérieure comparable"),
                )?;
            }
            "3" => baseline_diff()?,
            "4" => menu()?,
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_confirm_comparable_fixes() {
        let old = json!({"scan":{"revision":10,"deep":false,"requested":["sip"],"checks":{"sip":{"status":"completed"}}},"findings":[{"id":"mac.sip.enabled","level":"WARNING","title":"sip"}]});
        let mut new = old.clone();
        new["findings"][0]["level"] = json!("OK");
        assert!(compare(&old, &new).unwrap().contains("Corrigé"));
        new["scan"]["checks"]["sip"]["status"] = json!("partial");
        assert!(!compare(&old, &new).unwrap().contains("Corrigé"));
        new["scan"]["deep"] = json!(true);
        assert!(compare(&old, &new).is_err());
    }
}
