use crate::{
    state::{self, app, Profile},
    support::*,
    term::*,
};
use serde_json::{json, Value};

const LIMIT: usize = 120;
pub fn history(id: &str) -> std::path::PathBuf {
    app().join("metrics").join(format!("{id}.json"))
}
fn append(rows: &mut Value, v: &Value) -> R<bool> {
    let a = rows
        .as_array_mut()
        .ok_or_else(|| err("Historique illisible"))?;
    let changed = v["alert"] == true && !a.last().is_some_and(|p| p["alert"] == true);
    a.push(v.clone());
    a.drain(..a.len().saturating_sub(LIMIT));
    Ok(changed)
}
// Persist only numerical observations and the closed TLS status vocabulary.
fn metric(k: &str, v: &Value) -> Value {
    if k == "tls" {
        return match v.as_str() {
            Some(s @ ("DNS" | "TLS" | "CERT" | "TCP" | "-")) => json!(s),
            Some(s) => s
                .parse::<i64>()
                .map(|n| json!(n.to_string()))
                .unwrap_or_default(),
            None => Value::Null,
        };
    }
    if matches!(k, "cpu" | "ram" | "disk") {
        if v.as_f64().is_some_and(|x| (0.0..=100.0).contains(&x)) {
            return v.clone();
        }
        return Value::Null;
    }
    json!(v.as_u64())
}
pub fn sample(id: &str, v: &Value, cfg: &Value, failed: bool) -> R {
    let file = history(id);
    let lockfile = lock(&file)?;
    let mut rows = load(&file, json!([]))?;
    let exceeded = failed
        || ["cpu", "ram", "disk"].iter().any(|&k| {
            v[k].as_f64()
                .is_some_and(|n| n >= cfg[k].as_f64().unwrap_or(100.))
        });
    let previous = rows.as_array().and_then(|r| r.last());
    let alert = previous.is_some_and(|last| {
        let same = last["cause"] == if failed { "unavailable" } else { "load" };
        (exceeded && same && last["exceeded"] == true)
            || (last["alert"] == true
                && (exceeded
                    || ["cpu", "ram", "disk"].iter().any(|k| {
                        v[*k]
                            .as_f64()
                            .is_some_and(|n| n > cfg[*k].as_f64().unwrap_or(100.) - 5.)
                    })))
    });
    let mut point = json!({"at":now(),"cpu":metric("cpu",&v["cpu"]),"ram":metric("ram",&v["ram"]),"disk":metric("disk",&v["disk"]),"alert":alert,"exceeded":exceeded,"cause":if failed{"unavailable"}else{"load"}});
    if id != "mac" {
        point["online"] = json!(v["error"] == "");
        for k in [
            "rx",
            "tx",
            "running_services",
            "failed_services",
            "tcp_ms",
            "probe_ms",
            "tls",
        ] {
            point[k] = metric(k, &v[k]);
        }
    }
    let changed = append(&mut rows, &point)?;
    save(&file, &rows)?;
    drop(lockfile);
    if changed {
        notify(
            crate::notices::Priority::Warning,
            "Une machine nécessite votre attention.",
        )
    };
    Ok(())
}
fn setting() -> std::path::PathBuf {
    app().join("notifications.json")
}
fn enabled() -> bool {
    load(&setting(), json!(false)).is_ok_and(|v| v == true)
}
pub fn notify(priority: crate::notices::Priority, message: &str) {
    crate::notices::record(priority, "Système", message);
    if enabled() {
        let code =
            "on run argv\n display notification (item 1 of argv) with title \"Eclipse\"\nend run";
        if run("/usr/bin/osascript", &["-e", code, message]).is_err() {
            eprintln!("Notification macOS indisponible");
        }
    }
}
pub fn notifications() -> R {
    require(cfg!(target_os = "macos"), "Notifications réservées à macOS")?;
    let active = enabled();
    let label = if active { "Désactiver" } else { "Activer" };
    if select(&entries(&[
        (
            "1",
            &format!("{label} les notifications macOS · alertes et tâches en échec"),
        ),
        ("0", "Retour"),
    ]))? == "1"
    {
        save(&setting(), &json!(!active))?;
        notify(crate::notices::Priority::Info, "Notifications activées.");
    }
    Ok(())
}
pub fn plot(rows: &[Value], key: &str) -> String {
    let bars = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    rows.iter()
        .map(|r| match r[key].as_f64() {
            Some(n) if (0.0..=100.0).contains(&n) => bars[(n * 0.07).round() as usize],
            _ => '·',
        })
        .collect()
}
fn transfer(rows: &[Value], k: &str) -> String {
    let mut bytes = 0u64;
    let mut intervals = 0;
    for pair in rows.windows(2) {
        if let (Some(a), Some(b)) = (pair[0][k].as_u64(), pair[1][k].as_u64()) {
            if let Some(delta) = b.checked_sub(a) {
                bytes = bytes.saturating_add(delta);
                intervals += 1;
            }
        }
    }
    if intervals == 0 {
        return "—".into();
    }
    format!(
        "{:.2} Mio ({intervals} intervalles)",
        bytes as f64 / 1048576.
    )
}
fn remote_summary(rows: &[Value]) -> String {
    let Some(last) = rows.last() else {
        return String::new();
    };
    let mut total = 0;
    let mut success = 0;
    let graph: String = rows
        .iter()
        .map(|r| match r["online"].as_bool() {
            Some(true) => {
                total += 1;
                success += 1;
                '█'
            }
            Some(false) => {
                total += 1;
                '×'
            }
            None => '·',
        })
        .collect();
    let rate = if total > 0 {
        format!(
            "{:.1}% ({success}/{total})",
            100. * success as f64 / total as f64
        )
    } else {
        "—".into()
    };
    let num = |key: &str| {
        last[key]
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or("—".into())
    };
    format!("Sondes  {graph} {rate} réussies\nDurée de la sonde SSH {} ms · TCP 443 {} ms · TLS {}\nServices actifs {} · en échec {}\nReçu {} · envoyé {}",num("probe_ms"),num("tcp_ms"),safe(state::text(&last["tls"])),num("running_services"),num("failed_services"),transfer(rows,"rx"),transfer(rows,"tx"))
}
pub fn incidents() -> R<String> {
    let mut names = vec![("Mac".to_string(), "mac".to_string())];
    names.extend(
        state::read_profiles(false)?
            .into_iter()
            .map(|p| (p.name, p.tag)),
    );
    let mut lines = Vec::new();
    for (name, id) in names {
        let v = load(&history(&id), json!([]))?;
        let Some(last) = v.as_array().and_then(|a| a.last()) else {
            continue;
        };
        if last["alert"] == true {
            let mut line = format!(
                "{name} · alerte au {} · CPU {} RAM {} disque {}",
                state::text(&last["at"]),
                last["cpu"],
                last["ram"],
                last["disk"]
            );
            if id != "mac" {
                line.push_str(&format!(
                    " · SSH {} · services en échec {} · TLS {}",
                    last["online"],
                    last["failed_services"],
                    state::text(&last["tls"])
                ));
            }
            lines.push(safe(&line));
        }
    }
    Ok(lines.join("\n"))
}
fn measure(profile: Option<&Profile>) -> R {
    if let Some(p) = profile {
        crate::network::fleet(Some(p))?;
    } else {
        crate::local::measure()?;
    }
    Ok(())
}
pub fn open() -> R {
    let profiles = state::read_profiles(false)?;
    let mut current: Option<&Profile> = None;
    let mut range = 30;
    let mut auto = false;
    loop {
        let (id, name) = current
            .map(|p| (p.tag.as_str(), p.name.as_str()))
            .unwrap_or(("mac", "Mac"));
        header(&format!("PERFORMANCES // {name}"));
        let data = load(&history(id), json!([]))?;
        let rows = data.as_array().ok_or_else(|| err("Historique illisible"))?;
        let rows = &rows[rows
            .len()
            .saturating_sub(range.min(width().saturating_sub(22).max(1)))..];
        if let (Some(first), Some(last)) = (rows.first(), rows.last()) {
            ui_line!(
                "{} relevés · {} → {}",
                rows.len(),
                safe(state::text(&first["at"])),
                safe(state::text(&last["at"]))
            );
            for (key, label) in [("cpu", "CPU"), ("ram", "RAM"), ("disk", "Disque")] {
                let latest = last[key]
                    .as_f64()
                    .map(|n| format!("{n:.1}%"))
                    .unwrap_or("—".into());
                ui_line!("{label:7} {} {latest}", cyan(&plot(rows, key)));
            }
            ui_line!("Échelle 0–100 % · point = mesure absente · dernier relevé à droite");
            if current.is_some() {
                ui_line!("{}", remote_summary(rows));
            }
            if last["alert"] == true {
                ui_line!("{}", red("Dernier relevé en alerte"));
            }
        } else {
            ui_line!("Aucun relevé enregistré. Utilise [r] pour commencer.");
        }
        if auto {
            ui_line!("Actualisation dans 30 s · Entrée pour arrêter");
            crate::cockpit::shell::refresh()?;
            if !crossterm::event::poll(std::time::Duration::from_secs(30))? {
                measure(current)?;
                continue;
            }
            crossterm::event::read()?;
            auto = false;
        }
        let mut menu = entries(&[
            ("a", "Actualisation automatique · 30 s"),
            (
                "r",
                if current.is_some() {
                    "Mesurer via SSH et TLS"
                } else {
                    "Mesurer le Mac"
                },
            ),
            ("p", "Choisir une machine"),
            ("z", "Changer la fenêtre · 30 / 120 relevés"),
            ("0", "Retour"),
        ]);
        if crate::desktop::active() {
            menu.retain(|(k, _)| k != "a");
        }
        match select(&menu)?.as_str() {
            "0" => return Ok(()),
            "r" => measure(current)?,
            "a" => {
                measure(current)?;
                auto = true;
            }
            "z" => range = if range == 30 { 120 } else { 30 },
            "p" => {
                let mut m = entries(&[("m", "Mac")]);
                m.extend(
                    profiles
                        .iter()
                        .enumerate()
                        .map(|(i, p)| ((i + 1).to_string(), p.label.clone())),
                );
                m.extend(entries(&[("0", "Retour")]));
                let k = select(&m)?;
                if k == "m" {
                    current = None;
                } else if let Some(p) = k
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| i.checked_sub(1))
                    .and_then(|i| profiles.get(i))
                {
                    current = Some(p);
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
    fn counters_and_legacy_samples() {
        let rows = [
            json!({}),
            json!({"online":true,"rx":0}),
            json!({"online":true,"rx":1048576}),
            json!({"online":false,"rx":2}),
        ];
        assert!(remote_summary(&rows).contains("66.7% (2/3)"));
        assert!(transfer(&rows, "rx").starts_with("1.00 Mio"));
        assert_eq!(transfer(&rows, "tx"), "—");
    }
    #[test]
    fn history_excludes_free_text() {
        for name in ["cpu", "tcp_ms", "tls", "rx"] {
            assert!(metric(name, &json!("private-content")).is_null());
        }
        assert_eq!(metric("tls", &json!("CERT")), "CERT");
        assert_eq!(metric("tls", &json!("-2")), "-2");
        assert_eq!(metric("rx", &json!(23)), 23);
    }
    #[test]
    fn history_and_alert_transitions() {
        let mut rows = json!([]);
        for i in 0..123 {
            assert_eq!(
                append(&mut rows, &json!({"alert":i%3!=0,"cpu":i})).unwrap(),
                i % 3 == 1
            );
        }
        assert_eq!(rows[0]["cpu"], 3);
        assert_eq!(
            plot(&[json!({"ram":0}), json!({}), json!({"ram":100})], "ram"),
            "▁·█"
        );
    }
}
