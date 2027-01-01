use crate::{audit, dashboard, files, local, preferences, security, state, support::*, term::safe};
use serde_json::{json, Value};
use std::fs;

fn row(title: &str, detail: &str, status: &str, tone: &str) -> Value {
    json!({"title":safe(title),"detail":safe(detail),"status":safe(status),"tone":tone})
}
fn section(rows: R<Vec<Value>>) -> Value {
    match rows {
        Ok(items) => json!({"items":items}),
        Err(e) => json!({"items":[],"error":safe(&e.to_string())}),
    }
}
fn servers() -> R<Vec<Value>> {
    let hosts = crate::adaptive::host_revision().ok();
    Ok(state::profiles()?
        .iter()
        .map(|p| {
            let (status, tone) = if p.state.contains("ancien") {
                ("Ancien relevé", "warning")
            } else if p.state.starts_with("OK ") {
                ("Relevé OK", "ok")
            } else if p.state.starts_with("ERROR") {
                ("Échec", "error")
            } else if p.state.starts_with("PARTIAL") {
                ("Partiel", "warning")
            } else {
                ("Non vérifié", "")
            };
            let mut item = row(&p.name, &p.state, status, tone);
            item["revision"] = json!(p.tag);
            item["target"] = json!(hosts
                .as_deref()
                .map(|rev| crate::adaptive::identity(p, rev)));
            item["role"] = json!(p.raw["role"].as_str().unwrap_or("monitor"));
            item["port"] = json!(p.raw["port"].as_u64().unwrap_or(22));
            item["metrics"] = json!(p.sample);
            item
        })
        .collect())
}
fn activity() -> R<Vec<Value>> {
    let (_, entries) = audit::entries(500).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            err("Journal absent ou incomplet")
        } else {
            e
        }
    })?;
    let profiles = if entries.iter().any(|e| e.revision.is_some()) {
        state::read_profiles(false).unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(entries
        .iter()
        .map(|e| {
            let (status, tone) = match e.success {
                Some(true) => ("OK", "ok"),
                Some(false) => ("Échec", "error"),
                None if e.event.ends_with("-begin") => ("Début", ""),
                _ => ("Inconnu", ""),
            };
            let mut item = row(&e.event, &e.at, status, tone);
            let mut context = e.context.clone();
            if let Some(tag) = &e.revision {
                context.retain(|line| !line.starts_with("Profil · "));
                if let Some(profile) = profiles.iter().find(|p| &p.tag == tag) {
                    context.push(format!("Profil · {}", profile.name));
                }
            }
            item["context"] = json!(context);
            match e.outcome.as_deref() {
                Some("denied") => item["status"] = json!("Refusé"),
                Some("cancelled") => item["status"] = json!("Annulé"),
                _ => {}
            }
            item["diagnostic"] = crate::diagnostics::activity(&e.event, e.success);
            item["output"] = json!(e.output);
            if e.event == "job-skipped" {
                item["status"] = json!("En attente");
                item["tone"] = json!("warning");
            }
            item
        })
        .collect())
}
fn copies() -> R<Vec<Value>> {
    let root = files::recovery();
    if !root.try_exists()? {
        return Ok(vec![]);
    }
    require(
        root.symlink_metadata()?.is_dir(),
        "Répertoire de récupération invalide",
    )?;
    let mut names = vec![];
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("snapshot-") && entry.file_type()?.is_dir() {
            names.push(name);
        }
    }
    names.sort_unstable();
    Ok(names
        .iter()
        .rev()
        .map(|n| row(n, "Copie locale", "Non testée", ""))
        .collect())
}
fn protection() -> R<Value> {
    let report = security::latest()?;
    let items = report["findings"]
        .as_array()
        .ok_or_else(|| err("Rapport illisible"))?
        .iter()
        .enumerate()
        .map(|(index, f)| {
            let level = state::text(&f["level"]);
            let mut item = row(
                state::text(&f["title"]),
                state::text(&f["remediation"]),
                level,
                match level {
                    "CRITICAL" | "ERROR" => "error",
                    "WARNING" | "REVIEW" => "warning",
                    "OK" => "ok",
                    _ => "",
                },
            );
            item["diagnostic"] = crate::diagnostics::finding(f);
            item["finding"] = json!(safe(state::text(&f["id"])));
            item["evidence"] = json!(safe(state::text(&f["detail"])));
            item["revision"] = json!(crate::inspection::reference(&report, index));
            item
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"items":items,"at":safe(state::text(&report["created_at"])),"alerts":state::count(&report)}),
    )
}
pub fn partial(name: &str) -> R {
    let data = match name {
        "system" => {
            json!({"metrics":local::desktop_metrics(),"free":fs2::available_space(state::home()).ok()})
        }
        "servers" => {
            json!({"servers":section(servers()),"monitor":crate::adaptive::dashboard().ok()})
        }
        "profiles" => {
            json!({"servers":section(servers()),"docker":section(crate::inspection::local_list())})
        }
        "activity" => json!({"activity":section(activity())}),
        "security" => json!({"security":protection().unwrap_or_else(|e|section(Err(e)))}),
        "copies" => json!({"copies":section(copies())}),
        _ => return Err(err("Section inconnue")),
    };
    println!("{}", json!({"schema":1,"section":name,"data":data}));
    Ok(())
}
pub fn overview() -> R {
    let [cpu, ram, disk] = local::desktop_metrics();
    let history = state::json(&dashboard::history("mac"))
        .ok()
        .and_then(|v| {
            let rows = v.as_array()?;
            Some(
                rows.iter()
                    .skip(rows.len().saturating_sub(30))
                    .map(|r| {
                        ["cpu", "ram", "disk"]
                            .map(|k| r[k].as_f64().filter(|n| (0.0..=100.0).contains(n)))
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .unwrap_or_default();
    let security = protection().unwrap_or_else(|e| section(Err(e)));
    let data = json!({"version":env!("CARGO_PKG_VERSION"),"host":safe(&local::hostname()),"metrics":[cpu,ram,disk],
        "history":history,"free":fs2::available_space(state::home()).ok(),"settings":preferences::current(),
        "servers":section(servers()),"activity":section(activity()),"copies":section(copies()),
        "monitor":crate::adaptive::dashboard().ok(),"security":security,"docker":section(crate::inspection::local_list())});
    println!("{data}");
    Ok(())
}
