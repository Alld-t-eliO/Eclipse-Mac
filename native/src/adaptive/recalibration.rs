//! Owner-only, inside the existing authenticated store transaction.
use super::*;

pub fn supported(k: &str) -> bool {
    matches!(
        k,
        "cpu" | "ram" | "swap" | "disk" | "rx_KiBs" | "tx_KiBs" | "disk_MB_KiBs"
    )
}

pub fn approve(c: &Connection, a: &str, input: &Value, at: i64) -> R {
    let k = text(&input["rule"]);
    let cause = text(&input["cause"]);
    let note = text(&input["note"]);
    let p = Policy::load(c, a)?;
    let asset = last(c, "assets", a)?;
    let base = last(c, "baselines", a)?;
    let mut item = events::active(c, a, k)?.ok_or_else(|| err("Incident absent"))?;
    let seen = num(&item, "seen");
    require(
        supported(k)
            && item["candidate"] == true
            && item["id"] == input["id"]
            && input["seen"] == seen
            && num(&item, "clear") == 0
            && item["excepted"] == false
            && matches!(
                text(&item["status"]),
                "pending" | "watch" | "later" | "legitimate"
            )
            && matches!(text(&item["level"]), "INFORMATION" | "REVIEW")
            && (0..=p.interval * 120).contains(&(at - seen))
            && p.learning
            && p.maintenance <= seen
            && asset["last"] == seen
            && asset["trusted"] == true
            && base["id"].is_string()
            && asset["base"] == base["id"]
            && (0..=p.deep * 60).contains(&(at - num(&asset, "deep")))
            && !correlation::concerning(c, a)?,
        "Relevé périmé, non fiable ou non admissible",
    )?;
    let low = item["decrease"] == true;
    require(
        !note.trim().is_empty()
            && match cause {
                "habit" => k != "disk",
                "cleanup" | "rotation" | "uninstall" => k == "disk" && low,
                "installation" | "backup" => k == "disk" && !low,
                _ => false,
            },
        "Cause ou justification invalide",
    )?;
    let context = text(&item["context"]);
    let scope = if k == "disk" { "volume" } else { context };
    let mut profile = last(c, "behavior_profiles", a)?;
    let anchor = profile["anchors"][scope][k]
        .as_f64()
        .ok_or_else(|| err("Profil absent"))?;
    let rows = rows(c, "observations", a, 3)?;
    let mut values = Vec::new();
    let mut previous = seen;
    let bounded = matches!(k, "cpu" | "ram" | "disk");
    for row in &rows {
        let t = num(row, "at");
        let v = row["raw"][k]
            .as_f64()
            .ok_or_else(|| err("Mesure absente"))?;
        require(
            row["eligible"] == true
                && row["base"] == base["id"]
                && row["admission"][k] == "anomalie"
                && (k == "disk" || row["context"] == context)
                && t >= num(&item, "opened")
                && if values.is_empty() {
                    t == seen
                } else {
                    (60..=p.interval * 180).contains(&(previous - t))
                }
                && v.is_finite()
                && v >= 0.
                && (!bounded || v < p.limit(k) as f64)
                && (if low { v < anchor } else { v > anchor }),
            "Trois anomalies consécutives fiables sont nécessaires",
        )?;
        previous = t;
        values.push(v);
    }
    values.sort_by(f64::total_cmp);
    require(
        values.len() == 3
            && values[2] - values[0]
                <= if bounded {
                    2.
                } else {
                    (values[1] * 0.05).max(1.)
                },
        "Trois mesures stables sont nécessaires",
    )?;
    events::decide(
        c,
        a,
        text(&item["id"]),
        "legitimate",
        &format!("{cause} · {note}"),
        0,
        at,
    )?;
    put(c, "profile_history", a, "previous", at, &profile)?;
    let mut samples = profile["samples"].as_array().cloned().unwrap_or_default();
    for sample in &mut samples {
        if k == "disk" || sample["context"] == context {
            if let Some(map) = sample["values"].as_object_mut() {
                map.remove(k);
            }
        }
    }
    for row in rows {
        if let Some(sample) = samples.iter_mut().find(|r| r["at"] == row["at"]) {
            sample["values"][k] = row["raw"][k].clone();
        } else {
            samples.push(
                json!({"at":row["at"],"context":row["context"],"values":{(k):row["raw"][k]}}),
            );
        }
    }
    samples.retain(|r| r["values"].as_object().is_some_and(|m| !m.is_empty()));
    samples.sort_by_key(|r| num(r, "at"));
    samples.drain(..samples.len().saturating_sub(512));
    profile["samples"] = json!(samples);
    profile["anchors"][scope][k] = json!(values[1]);
    profile["widths"][scope][k] = json!(12.);
    profile["stats"][k] = json!({"count":3,"anchor":values[1]});
    put(c, "behavior_profiles", a, "live", at, &profile)?;
    item["cause"] = json!(cause);
    events::close(c, a, &mut item, "recalibrated", at)
}
