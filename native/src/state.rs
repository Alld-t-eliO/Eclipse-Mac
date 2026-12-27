//! Read the existing registries and cached profile metrics.
use crate::term::safe;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn home() -> PathBuf {
    PathBuf::from(env::var_os("HOME").unwrap_or_default())
}
pub(crate) fn app() -> PathBuf {
    home().join("Library/Application Support/Eclipse")
}
pub(crate) fn location(key: &str, default: PathBuf) -> PathBuf {
    match env::var(key) {
        Ok(v) if v.starts_with("~/") => home().join(&v[2..]),
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => default,
    }
}
pub(crate) fn infra() -> PathBuf {
    location("ECLIPSE_INFRA_HOME", app().join("infrastructure"))
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Valeur incorrecte · enregistrement local ou taille",
    )
}
pub(crate) fn bytes(path: &Path) -> io::Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return Err(invalid());
    }
    let mut buf = Vec::new();
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(invalid());
    }
    f.take(4 * 1024 * 1024 + 1).read_to_end(&mut buf)?;
    if buf.len() > 4 * 1024 * 1024 {
        return Err(invalid());
    }
    Ok(buf)
}
fn parse(data: &[u8]) -> io::Result<Value> {
    serde_json::from_slice(data).map_err(|_| invalid())
}
pub(crate) fn json(path: &Path) -> io::Result<Value> {
    parse(&bytes(path)?)
}
pub(crate) fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("-")
}
pub(crate) fn age(v: &Value) -> Option<i64> {
    let stamp = v.as_str()?.parse::<jiff::Timestamp>().ok()?.as_second();
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64 - stamp)
}
pub fn password_current() -> bool {
    let path = location(
        "ECLIPSE_SECURITY_STATE_PATH",
        app().join("security-state.json"),
    );
    json(&path)
        .ok()
        .and_then(|v| age(&v["passwords_changed_at"]))
        .is_some_and(|n| (0..183 * 86400).contains(&n))
}
pub(crate) fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub(crate) fn ascii_string(s: &str) -> String {
    let mut out = String::new();
    for c in serde_json::to_string(s).unwrap().encode_utf16() {
        if c < 127 {
            out.push(c as u8 as char);
        } else {
            out.push_str(&format!("\\u{c:04x}"));
        }
    }
    out
}
pub(crate) fn revision(v: &Value) -> io::Result<String> {
    // Match Profile.tag including json.dumps spacing, field defaults and ASCII escaping.
    let mut pairs = Vec::new();
    for (field, default) in [
        ("folder", ""),
        ("host", ""),
        ("identity", ""),
        ("kind", "linux"),
        ("name", ""),
        ("port", ""),
        ("role", "monitor"),
        ("tls", ""),
        ("user", ""),
    ] {
        let value = if field == "port" {
            match &v[field] {
                Value::Null => "null".into(),
                Value::Number(n) => n.to_string(),
                _ => return Err(invalid()),
            }
        } else {
            ascii_string(v[field].as_str().unwrap_or(default))
        };
        pairs.push(format!("{}: {}", ascii_string(field), value));
    }
    Ok(digest(format!("{{{}}}", pairs.join(", ")).as_bytes())[..20].to_string())
}
#[derive(Clone)]
pub struct Profile {
    pub name: String,
    pub tag: String,
    pub label: String,
    pub state: String,
    pub raw: Value,
    sample: [Option<f64>; 3],
    stale: bool,
    failed: bool,
}
pub fn profiles() -> io::Result<Vec<Profile>> {
    read_profiles(true)
}
pub fn read_profiles(metrics: bool) -> io::Result<Vec<Profile>> {
    let data = match json(&infra().join("profiles.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    let rows = data.as_array().ok_or_else(invalid)?;
    if rows.len() > 256 {
        return Err(invalid());
    }
    let mut result = Vec::new();
    for row in rows {
        let name = row["name"].as_str().ok_or_else(invalid)?;
        if name.is_empty()
            || name.len() > 40
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err(invalid());
        }
        crate::network::validate(row)?;
        if result
            .iter()
            .any(|p: &Profile| p.name.eq_ignore_ascii_case(name))
        {
            return Err(invalid());
        }
        let tag = revision(row)?;
        let host = row["host"].as_str().ok_or_else(invalid)?;
        let user = row["user"].as_str().unwrap_or("");
        let login = if user.is_empty() {
            host.to_owned()
        } else {
            format!("{user}@{host}")
        };
        let role = row["role"].as_str().unwrap_or("monitor");
        let label = safe(&format!("{name} · {role} · {login}"));
        let mut sample = [None; 3];
        let mut failed = false;
        let mut expired = true;
        let state = if !metrics {
            String::new()
        } else {
            match json(&infra().join("state").join(format!("{tag}.json"))) {
                Ok(m) => {
                    sample = ["cpu", "ram", "disk"]
                        .map(|key| m[key].as_f64().filter(|v| (0.0..=100.0).contains(v)));
                    failed = !matches!(m["error"].as_str(), Some(""));
                    let status = if failed {
                        "ERROR"
                    } else if sample.contains(&None) {
                        "PARTIAL"
                    } else {
                        "OK"
                    };
                    expired = !age(&m["at"]).is_some_and(|t| (0..=300).contains(&t));
                    let stale = if expired { " · ancien" } else { "" };
                    safe(&format!("{status} · {}{stale}", text(&m["at"])))
                }
                Err(_) => "non vérifié".into(),
            }
        };
        result.push(Profile {
            name: name.into(),
            tag,
            label,
            state,
            raw: row.clone(),
            sample,
            stale: expired,
            failed,
        });
    }
    Ok(result)
}
pub struct Favorite {
    pub name: String,
    pub label: String,
    pub token: String,
}
pub fn favorites() -> io::Result<Vec<Favorite>> {
    let path = location("ECLIPSE_FAVORIS_PATH", app().join("favorites.json"));
    let data = match bytes(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        other => other?,
    };
    let token = digest(&data);
    let obj = parse(&data)?;
    Ok(obj
        .as_object()
        .ok_or_else(invalid)?
        .iter()
        .take(100)
        .map(|(name, item)| Favorite {
            name: name.clone(),
            label: safe(text(&item["label"])),
            token: token.clone(),
        })
        .collect())
}
pub fn activity() -> Vec<String> {
    let p = home().join(".local/state/eclipse/audit.jsonl");
    let Ok(data) = bytes(&p) else {
        return vec![if p.exists() {
            "Activité indisponible".into()
        } else {
            "Aucune activité enregistrée.".into()
        }];
    };
    data.split(|b| *b == b'\n')
        .rev()
        .filter_map(|line| parse(line).ok())
        .take(3)
        .map(|r| {
            safe(&format!(
                "{} · {} · {}",
                text(&r["timestamp"]),
                text(&r["event"]),
                if r["success"] == true { "ok" } else { "échec" }
            ))
        })
        .collect()
}
pub(crate) fn count(report: &Value) -> usize {
    report["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| matches!(text(&f["level"]), "WARNING" | "ERROR" | "CRITICAL"))
        .count()
}
fn same_scope(a: &Value, b: &Value) -> bool {
    let (a, b) = (&a["scan"], &b["scan"]);
    let Some(keys) = a["requested"].as_array() else {
        return false;
    };
    !keys.is_empty()
        && a["revision"].is_number()
        && a["deep"].is_boolean()
        && ["revision", "deep", "requested"]
            .iter()
            .all(|k| a[*k] == b[*k])
        && keys.iter().all(|k| {
            k.as_str().is_some_and(|k| {
                a["checks"][k]["status"] == "completed" && b["checks"][k]["status"] == "completed"
            })
        })
}
pub fn overview() -> (Vec<String>, Vec<String>) {
    let mut alerts = Vec::new();
    let mut changes = Vec::new();
    let dir = app().join("security-reports");
    let candidates = fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension()?.to_str()? != "json" {
                return None;
            }
            Some((p.symlink_metadata().ok()?.modified().ok()?, p))
        });
    // Keep only the newest 20 paths, with the path as a stable tie breaker.
    let mut paths = std::collections::BinaryHeap::with_capacity(21);
    for entry in candidates {
        paths.push(std::cmp::Reverse(entry));
        if paths.len() > 20 {
            paths.pop();
        }
    }
    let mut reports = paths
        .into_sorted_vec()
        .into_iter()
        .map(|r| r.0)
        .filter_map(|(_, p)| json(&p).ok())
        .filter(|r| r["findings"].is_array());
    if let Some(last) = reports.next() {
        alerts.push(safe(&format!(
            "Dernière analyse · {} · {} alertes",
            text(&last["created_at"]),
            count(&last)
        )));
        if !age(&last["created_at"]).is_some_and(|a| (0..=604800).contains(&a)) {
            alerts.push("Analyse ancienne ou sans date. Actualiser avec [1].".into());
        }
        if let Some(rows) = last["findings"].as_array() {
            for row in rows
                .iter()
                .filter(|r| matches!(text(&r["level"]), "ERROR" | "WARNING" | "CRITICAL"))
                .take(3)
            {
                alerts.push(safe(&format!(
                    "[{}] {}",
                    text(&row["level"]),
                    text(&row["title"])
                )));
            }
        }
        if let Some(prev) = reports.find(|r| same_scope(&last, r)) {
            changes.push(safe(&format!(
                "Alertes · {} → {} depuis le {}",
                count(&prev),
                count(&last),
                text(&prev["created_at"])
            )));
        } else {
            changes.push("Aucune analyse antérieure comparable.".into());
        }
    } else {
        alerts.push(if paths_present(&dir) {
            "Aucun rapport récent lisible.".into()
        } else {
            "Aucune analyse enregistrée. Utiliser [1] pour commencer.".into()
        });
        changes.push("Deux analyses comparables sont nécessaires.".into());
    }
    let tasks = location("ECLIPSE_AUTOMATION_HOME", app().join("automation")).join("jobs.json");
    if let Ok(v) = json(&tasks) {
        let rows = v.as_array().into_iter().flatten();
        let bad = rows
            .clone()
            .filter(|j| j["last_returncode"].as_i64().unwrap_or(0) != 0)
            .count();
        let due = rows.filter(|j| crate::tasks::due(j)).count();
        if due + bad > 0 {
            alerts.push(format!("Automatisations · {due} à lancer, {bad} en échec"));
        }
    }
    (alerts, changes)
}
fn paths_present(path: &Path) -> bool {
    path.read_dir().is_ok_and(|mut d| d.next().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_python_profile() {
        let row = serde_json::json!({"host":"example.org","name":"demo","identity":"/tmp/clé","port":22,"user":"user"});
        assert_eq!(revision(&row).unwrap(), "e929877f70db71d09259");
    }
    #[test]
    fn partial_checks_are_not_comparable() {
        let row = serde_json::json!({"scan":{"revision":1,"requested":["disk"],"deep":false,"checks":{"disk":{"status":"partial"}}}});
        assert!(!same_scope(&row, &row));
    }
}

pub fn records(kind: &str) -> io::Result<Vec<String>> {
    let mut lines = Vec::new();
    if kind == "logs" || kind == "notes" {
        let path = if kind == "logs" {
            home().join(".local/state/eclipse/audit.jsonl")
        } else {
            location("ECLIPSE_MEMORY_PATH", app().join("memory.jsonl"))
        };
        if !path.exists() {
            return Ok(lines);
        }
        let data = bytes(&path)?;
        for row in data
            .split(|b| *b == b'\n')
            .rev()
            .filter(|s| !s.is_empty())
            .take(200)
        {
            let v = parse(row)?;
            let info = if kind == "logs" {
                format!(
                    "{} · {} · {}",
                    text(&v["timestamp"]),
                    text(&v["event"]),
                    if v["success"] == true { "ok" } else { "échec" }
                )
            } else {
                format!(
                    "{} · {} · {}",
                    text(&v["created_at"]),
                    text(&v["project"]),
                    text(&v["text"])
                )
            };
            lines.push(safe(&info));
        }
    } else if kind == "scripts" || kind == "automations" {
        let path = if kind == "scripts" {
            location("ECLIPSE_SCRIPTS_HOME", app().join("scripts")).join("registry.json")
        } else {
            location("ECLIPSE_AUTOMATION_HOME", app().join("automation")).join("jobs.json")
        };
        if !path.exists() {
            return Ok(lines);
        }
        let data = json(&path)?;
        for v in data.as_array().ok_or_else(invalid)?.iter().take(200) {
            let info = if kind == "scripts" {
                format!("{} · {}", text(&v["name"]), text(&v["description"]))
            } else {
                format!(
                    "{} · {} · {} · tentative {} · succès {}",
                    text(&v["name"]),
                    text(&v["every"]),
                    if v["enabled"] == false { "off" } else { "on" },
                    text(&v["last_run_at"]),
                    text(&v["last_success_at"])
                )
            };
            lines.push(safe(&info));
        }
    } else if kind == "recovery" {
        let path = location("ECLIPSE_RECOVERY_HOME", app().join("recovery"));
        if !path.exists() {
            return Ok(lines);
        }
        for item in path.read_dir()?.take(500) {
            let e = item?;
            let n = e.file_name().to_string_lossy().to_string();
            if e.file_type()?.is_dir() && n.starts_with("snapshot-") {
                lines.push(safe(&n));
            }
        }
        lines.sort();
        lines.reverse();
    } else if kind == "plugins" {
        for raw in crate::bundled::PLUGINS {
            let v: Value = serde_json::from_str(raw)?;
            lines.push(format!(
                "{} · bundled · {}",
                text(&v["name"]),
                text(&v["description"])
            ));
        }
        for root in [location("ECLIPSE_PLUGINS_HOME", app().join("plugins"))] {
            if !root.exists() {
                continue;
            }
            for item in root.read_dir()?.take(200) {
                let e = item?;
                let path = e.path().join("plugin.json");
                if e.file_type()?.is_dir() && path.exists() {
                    let v = json(&path)?;
                    lines.push(safe(&format!(
                        "{} · {} · {}",
                        text(&v["name"]),
                        if v["enabled"] == true { "on" } else { "off" },
                        text(&v["description"])
                    )));
                }
            }
        }
        lines.sort();
    }
    Ok(lines)
}

fn thresholds(v: &Value) -> io::Result<[u64; 3]> {
    let settings = v.as_object().ok_or_else(invalid)?;
    let mut limits = [90, 85, 85];
    for (i, key) in ["cpu", "ram", "disk"].into_iter().enumerate() {
        if let Some(value) = settings.get(key) {
            limits[i] = value
                .as_u64()
                .filter(|n| (1..=100).contains(n))
                .ok_or_else(invalid)?;
        }
    }
    Ok(limits)
}

pub fn offline(only: bool) -> io::Result<String> {
    let limits = match json(&infra().join("limits.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => [90, 85, 85],
        other => thresholds(&other?)?,
    };
    let profiles = profiles()?;
    let mut rows = Vec::new();
    let mut warnings = 0;
    for p in &profiles {
        let mut flags = Vec::new();
        if p.stale {
            flags.push("STALE");
        }
        if p.failed {
            flags.push("ERROR");
        }
        if p.sample.contains(&None) {
            flags.push("MISSING");
        }
        for (i, name) in ["CPU", "RAM", "DISK"].into_iter().enumerate() {
            if p.sample[i].is_some_and(|v| v >= limits[i] as f64) {
                flags.push(name);
            }
        }
        if !flags.is_empty() {
            warnings += 1;
        } else if only {
            continue;
        }
        let [cpu, ram, disk] = p
            .sample
            .map(|v| v.map_or("-".to_owned(), |n| format!("{n:.1}%")));
        rows.push(format!(
            "{} · {}\n  CPU {cpu}   RAM {ram}   DISK {disk}   {}",
            p.name,
            p.state,
            flags.join(", ")
        ));
    }
    Ok(format!("HORS LIGNE · {} machines · {warnings} à surveiller · TLS non vérifié\nCPU {}%   RAM {}%   DISK {}%   ·   périmé après 5 min\n{}",
        profiles.len(),limits[0],limits[1],limits[2],rows.join("\n")))
}

#[cfg(test)]
mod offline_tests {
    use super::*;
    #[test]
    fn threshold_overrides() {
        assert_eq!(
            thresholds(&serde_json::json!({"ram":20})).unwrap(),
            [90, 20, 85]
        );
        for bad in ["null", "0", "101", "true", "1.5"] {
            assert!(
                thresholds(&serde_json::json!({"cpu":parse(bad.as_bytes()).unwrap()})).is_err()
            );
        }
    }
}
