//! Review scope is narrower than incident identity. It never grants trust.
use super::*;

pub fn revision(item: &Value) -> String {
    state::digest(item.to_string().as_bytes())
}
pub fn check_revision(c: &Connection, a: &str, input: &Value) -> R {
    let i = if input["decision"] == "archived" {
        rows(c, "incidents", a, 1024)?
            .into_iter()
            .find(|i| i["id"] == input["id"] && i["rule"] == input["rule"])
    } else {
        events::active(c, a, text(&input["rule"]))?
    }
    .ok_or_else(|| err("Incident inactif"))?;
    if matches!(
        text(&input["decision"]),
        "temporary" | "legitimate" | "false_positive"
    ) {
        let mut current = i.clone();
        assess_age(&mut current, &Policy::load(c, a)?, clock());
        require(
            current["stale"] != true && num(&i, "clear") == 0,
            "Contrôle récent requis",
        )?;
    }
    require(
        input["id"] == i["id"] && input["revision"] == revision(&i),
        "Incident modifié, actualiser la sélection",
    )
}
pub fn accepted(i: &Value) -> bool {
    matches!(text(&i["status"]), "legitimate" | "false_positive")
}
pub fn sensitive(level: &str, rule: &str) -> bool {
    matches!(level, "UNKNOWN" | "CRITICAL") || (rule == "disk" && level == "SUSPICIOUS")
}
pub fn escalation(i: &Value, level: &str, saturated: bool, band: Option<i64>) -> bool {
    let rank = |l: &str| match l {
        "CRITICAL" => 4,
        "SUSPICIOUS" => 3,
        "REVIEW" => 2,
        "INFORMATION" => 1,
        _ => 0,
    };
    let old = if accepted(i) {
        text(&i["level"])
    } else {
        i["assessed"].as_str().unwrap_or_else(|| text(&i["level"]))
    };
    rank(level) > rank(old)
        || (i["clear"].as_i64().unwrap_or_default() > 0)
        || sensitive(level, text(&i["rule"]))
        || (saturated && i["saturated"] == false)
        || band
            .zip(i["band"].as_i64())
            .is_some_and(|(new, previous)| new > previous)
}
pub fn record(
    c: &Connection,
    a: &str,
    item: &Value,
    kind: &str,
    note: &str,
    expires: i64,
    at: i64,
) -> R<Value> {
    require(
        !note.trim().is_empty() && note.len() <= 512 && !note.chars().any(char::is_control),
        "Justification requise",
    )?;
    let d = json!({"scope":if item["scan"]==true{"scan"}else{"incident"},"id":random_id()?,"incident":item["id"],"at":at,"previous":item["status"],"rule":item["rule"],
 "fingerprint":item["fingerprint"],"observed":revision(item),"component":item["rule"],"machine":a,
 "origin":if kind=="identity_changed" || kind=="escalated"{"adaptive"}else{"owner-gui"},
 "decision":kind,"author":unsafe{libc::geteuid()},"note":note,"expires":expires,
 "revoked":matches!(kind,"revoke"|"identity_changed"|"escalated")});
    put(c, "user_decisions", a, text(&d["id"]), at, &d)?;
    Ok(d)
}
pub fn invalidate(c: &Connection, a: &str, i: &Value, reason: &str, at: i64) -> R {
    let d = record(c, a, i, reason, "Réexamen automatique", 0, at)?;
    if i["excepted"] == true {
        put(c, "exceptions", a, text(&i["fingerprint"]), at, &d)?;
    }
    Ok(())
}

// Legacy scan evidence is valid only for this exact report, never a future PID or path.
pub fn scan_decision(c: &Connection, input: &Value, at: i64) -> R {
    let report = last(c, "scans", "mac")?;
    let (idx, f) = report["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .find(|(i, _)| input["id"] == crate::inspection::reference(&report, *i))
        .ok_or_else(|| err("Contrôle remplacé"))?;
    let kind = text(&input["decision"]);
    require(
        matches!(
            kind,
            "legitimate" | "false_positive" | "confirmed" | "watch" | "later" | "revoke"
        ) && matches!(text(&f["level"]), "WARNING" | "REVIEW"),
        "Qualification impossible",
    )?;
    let id = crate::inspection::reference(&report, idx);
    let rule = text(&f["id"]);
    let prev = scan_states(c)?
        .remove(&id)
        .unwrap_or_else(|| json!("pending"));
    require(input["previous"] == prev, "Décision modifiée")?;
    let item = json!({"scan":true,"id":id,"rule":rule,"fingerprint":revision(f),"status":prev});
    record(c, "mac", &item, kind, text(&input["note"]), 0, at)?;
    Ok(())
}
pub fn scan_states(c: &Connection) -> R<serde_json::Map<String, Value>> {
    let mut states = serde_json::Map::new();
    let mut q=sql(c.prepare("SELECT json_extract(body,'$.incident'),json_extract(body,'$.decision') FROM user_decisions WHERE asset='mac' AND json_extract(body,'$.scope')='scan' ORDER BY at DESC,rowid DESC LIMIT 1024"))?;
    let rows = sql(q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))))?;
    for row in rows {
        let (k, v) = sql(row)?;
        states.entry(k).or_insert(json!(v));
    }
    Ok(states)
}
