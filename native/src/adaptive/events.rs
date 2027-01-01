use super::*;
pub(super) fn active(c: &Connection, a: &str, rule: &str) -> R<Option<Value>> {
    use rusqlite::OptionalExtension;
    let raw=sql(c.query_row("SELECT body FROM incidents JOIN active_rules ON incidents.asset=active_rules.asset AND incidents.id=active_rules.incident WHERE active_rules.asset=?1 AND active_rules.rule=?2",[a,rule],|r|r.get::<_,String>(0)).optional())?;
    raw.map(|s| serde_json::from_str(&s).map_err(|_| err("Incident invalide")))
        .transpose()
}
fn log(c: &Connection, a: &str, mut e: Value, at: i64) -> R {
    e["at"] = json!(at);
    e["event"] = json!(random_id()?);
    if e["decision_change"] != true
        || e["excepted"] == true
        || reviews::accepted(&e)
        || e["reopen"] == true
        || e["closed"].is_number()
    {
        delivery::track(c, a, &e, at)?;
    }
    put(c, "security_events", a, text(&e["event"]), at, &e)
}
pub fn close(c: &Connection, a: &str, item: &mut Value, status: &str, at: i64) -> R {
    item["status"] = json!(status);
    item["candidate"] = json!(false);
    item["closed"] = json!(at);
    sql(c.execute(
        "DELETE FROM active_rules WHERE asset=?1 AND incident=?2",
        [a, text(&item["id"])],
    ))?;
    put(c, "incidents", a, text(&item["id"]), at, item)?;
    let mut e = item.clone();
    e["level"] = json!(if status == "resolved" && num(item, "clear") >= 2 {
        "NORMAL"
    } else {
        "INFORMATION"
    });
    e["reason"] = json!(match status {
        "resolved" if num(item, "clear") >= 2 => "Retour confirmé sur deux contrôles",
        "superseded" => "Identité modifiée, nouvel incident",
        "recalibrated" => "Recalibrage confirmé par le propriétaire",
        _ => "Clôture manuelle",
    });
    log(c, a, e, at)
}
#[derive(Default, Clone, Copy)]
pub struct Evidence<'a> {
    pub context: Option<&'a str>,
    pub saturated: bool,
    pub band: Option<i64>,
    pub candidate: bool,
    pub reliable: bool,
    pub complete: bool,
    pub fresh: bool,
    pub compared: bool,
    pub consistent: bool,
    pub corroborated: bool,
}
impl Evidence<'_> {
    pub fn rating(self) -> (&'static str, &'static str) {
        if !self.fresh {
            return ("low", "Fraîcheur de la preuve non établie");
        }
        if !self.complete {
            return ("low", "Preuve incomplète ou mesure absente");
        }
        if !self.consistent {
            return ("low", "Contexte incohérent ou incertain");
        }
        if !self.reliable {
            return ("low", "Source distante non corroborée localement");
        }
        if self.corroborated {
            return ("high", "Sources distinctes et concordantes");
        }
        if self.compared {
            return (
                "high",
                "Mesure locale complète et comparaison avec une référence validée",
            );
        }
        (
            "medium",
            "Mesure locale récente, source unique sans référence validée",
        )
    }
}
pub fn detect(
    c: &Connection,
    a: &str,
    at: i64,
    rule: &str,
    level: &str,
    identity: &str,
    reason: &str,
) -> R {
    observe(
        c,
        a,
        at,
        rule,
        level,
        (identity, reason),
        Evidence {
            fresh: true,
            ..Default::default()
        },
    )
}
// RC2 embedded the observation context in load fingerprints. Only recognize
// known legacy keys on the active row, never match another asset or rule.
pub(super) fn metric_context<'a>(item: &'a Value, a: &str, rule: &str) -> Option<&'a str> {
    if let Some(ctx) = item["context"].as_str() {
        return Some(ctx);
    }
    [
        "repos",
        "normal",
        "intensif",
        "compilation",
        "sauvegarde",
        "maintenance",
        "indéterminé",
    ]
    .into_iter()
    .find(|ctx| {
        item["fingerprint"] == state::digest(format!("{a}:{rule}:load:{rule}:{ctx}").as_bytes())
    })
}
fn legacy_matches(item: &Value, a: &str, rule: &str, identity: &str) -> bool {
    if !item["context"].is_null() || metric_context(item, a, rule).is_none() {
        return false;
    }
    let high = identity == format!("load:{rule}:high");
    if !high && identity != format!("load:{rule}:low") {
        return false;
    }
    if item["saturated"] == true || matches!(rule, "backup_failures" | "failed_services") {
        return high;
    }
    let reason = text(&item["reason"]);
    if reason.contains(" · seuil ") {
        return high;
    }
    // Only unambiguous statistical deviations can inherit legacy exceptions.
    let Some((v, m)) = reason.split_once(" · médiane ") else {
        return false;
    };
    let number = |s: &str| s.split_whitespace().next()?.parse::<f64>().ok();
    let Some((_, anchor)) = m.split_once(" · ancre ") else {
        return false;
    };
    match (number(v), number(m), number(anchor)) {
        (Some(v), Some(m), Some(anchor)) => {
            if high {
                v > m.max(anchor)
            } else {
                v < m.min(anchor)
            }
        }
        _ => false,
    }
}
fn migrate_active(c: &Connection, a: &str, item: &mut Value, fp: &str) -> R {
    let old = text(&item["fingerprint"]);
    // Preserve the decision history, expiry and incident ID. Only re-key its live exception.
    sql(c.execute("UPDATE exceptions SET id=?1,body=json_set(body,'$.fingerprint',?1) WHERE asset=?2 AND id=?3 AND json_extract(body,'$.incident')=?4",rusqlite::params![fp,a,old,text(&item["id"])]))?;
    item["fingerprint"] = json!(fp);
    Ok(())
}
fn open_validation_changed(i: Option<&Value>, level: &str, evidence: Evidence) -> bool {
    i.is_some_and(|i| {
        (reviews::accepted(i) || i["excepted"] == true)
            && (reviews::escalation(i, level, evidence.saturated, evidence.band)
                || (i["confidence"] == "low" && evidence.rating().0 == "high"))
    })
}
pub fn observe(
    c: &Connection,
    a: &str,
    at: i64,
    rule: &str,
    level: &str,
    (identity, reason): (&str, &str),
    evidence: Evidence<'_>,
) -> R {
    let fp = state::digest(format!("{a}:{rule}:{identity}").as_bytes());
    let mut open = active(c, a, rule)?;
    if level == "NORMAL" {
        if let Some(i) = open.as_mut() {
            if at <= num(i, "seen").max(num(i, "last_clear")) {
                return Ok(());
            }
            i["last_clear"] = json!(at);
            let n = num(i, "clear") + 1;
            i["clear"] = json!(n);
            i["candidate"] = json!(false);
            if n >= 2 {
                close(c, a, i, "resolved", at)?
            } else {
                put(c, "incidents", a, text(&i["id"]), at, i)?
            }
        }
        return Ok(());
    }
    let mut migrated = false;
    let mut context_change = false;
    if let Some(i) = open.as_mut() {
        if at < num(i, "seen").max(num(i, "last_clear")) {
            return Ok(());
        }
        if let Some(ctx) = evidence.context {
            context_change = metric_context(i, a, rule) != Some(ctx);
            if i["fingerprint"] != fp && legacy_matches(i, a, rule, identity) {
                migrate_active(c, a, i, &fp)?;
                migrated = true;
            }
        }
    }
    let prev = open.as_mut();
    let invalidate = open_validation_changed(prev.as_deref(), level, evidence);
    let exception = !invalidate && level!="CRITICAL" && !(rule=="disk" && level=="SUSPICIOUS") && sql(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM exceptions WHERE asset=?1 AND id=?2 AND json_extract(body,'$.expires')>?3 AND json_extract(body,'$.revoked')=0 AND json_extract(body,'$.incident')=?4)",
        rusqlite::params![a,fp,at,prev.as_ref().map(|i|text(&i["id"]))],|r|r.get::<_,bool>(0)))?;
    let mut count = 1;
    let mut opened = at;
    let mut id = None;
    let mut unchanged = false;
    let (confidence, why) = evidence.rating();
    let mut status = "pending";
    if let Some(i) = prev {
        if i["fingerprint"] == fp {
            if !migrated
                && !invalidate
                && (num(i, "seen") == at
                    && (i["level"] == level || (i["level"] == "INFORMATION" && level == "REVIEW"))
                    && i["confidence"] == confidence)
            {
                return Ok(());
            }
            opened = num(i, "opened");
            id = Some(text(&i["id"]).to_owned());
            count = num(i, "count") + i64::from(at > num(i, "seen"));
            unchanged = !invalidate
                && i["excepted"] == exception
                && i["level"] == level
                && i["confidence"] == confidence
                && i["confidence_reason"] == why;
            status = if invalidate {
                reviews::invalidate(c, a, i, "escalated", at)?;
                "pending"
            } else if !exception && i["status"] == "temporary" {
                "pending"
            } else {
                text(&i["status"])
            };
        } else {
            if i["excepted"] == true || reviews::accepted(i) {
                reviews::invalidate(c, a, i, "identity_changed", at)?;
            }
            close(c, a, i, "superseded", at)?;
        }
    }
    let id = match id {
        Some(id) => id,
        None => random_id()?,
    };
    let class = if level == "REVIEW" && count == 1 {
        "INFORMATION"
    } else {
        level
    };

    let recommendation = match class {
        "UNKNOWN" => "Vérifier les droits, la connexion et la sonde.",
        "REVIEW" | "INFORMATION" => "Comparer plusieurs relevés et vérifier le contexte de charge.",
        "CRITICAL" => "Contrôler la protection localement sans délai.",
        _ => "Comparer les éléments du rapport avant toute autorisation.",
    };
    let mut e = json!({"id":id,"context":evidence.context,"fingerprint":fp,"rule":rule,"opened":opened,"seen":at,"count":count,"level":class,"consistent":evidence.consistent,"compared":evidence.compared,"assessed":level,"band":evidence.band,"confidence":confidence,"decrease":identity.ends_with(":low"),"candidate":evidence.candidate && count>=3 && !exception,"saturated":evidence.saturated,"confidence_reason":why,"evidence":if !evidence.complete{"partial"}else{"observed"},"status":status,"excepted":exception,"reason":reason,"recommendation":recommendation});
    put(c, "incidents", a, &id, at, &e)?;
    sql(c.execute(
        "INSERT OR REPLACE INTO active_rules VALUES(?1,?2,?3)",
        [a, rule, &id],
    ))?;
    if !unchanged || count == 1 || count == 2 && level == "REVIEW" {
        log(c, a, e, at)?
    } else if context_change {
        e["context_only"] = json!(true);
        log(c, a, e, at)?
    }
    Ok(())
}
pub fn decide(c: &Connection, a: &str, id: &str, kind: &str, note: &str, hours: i64, at: i64) -> R {
    require(
        !note.trim().is_empty() && note.len() <= 512 && !note.chars().any(char::is_control),
        "Justification requise",
    )?;
    let mut item = rows(c, "incidents", a, 1024)?
        .into_iter()
        .find(|e| e["id"] == id)
        .ok_or_else(|| err("Incident absent"))?;
    let expires = if kind == "temporary" {
        require(
            (1..=168).contains(&hours)
                && item["level"] != "CRITICAL"
                && !(item["rule"] == "disk" && item["level"] == "SUSPICIOUS")
                && item["level"] != "UNKNOWN"
                && item["status"] != "resolved"
                && item["status"] != "archived",
            "Exception refusée",
        )?;
        at + hours * 3600
    } else {
        0
    };
    require(
        matches!(
            kind,
            "legitimate"
                | "false_positive"
                | "temporary"
                | "watch"
                | "confirmed"
                | "later"
                | "revoke"
                | "resolved"
                | "archived"
        ),
        "Décision inconnue",
    )?;
    require(
        !matches!(kind, "legitimate" | "false_positive")
            || !reviews::sensitive(text(&item["level"]), text(&item["rule"])),
        "Ce risque doit rester visible",
    )?;
    require(
        !item["closed"].is_number() || matches!(kind, "archived" | "revoke"),
        "Incident déjà clos",
    )?;
    let reopen = reviews::accepted(&item) || item["excepted"] == true;
    let d = reviews::record(c, a, &item, kind, note, expires, at)?;
    if kind == "temporary" || item["excepted"] == true {
        put(c, "exceptions", a, text(&item["fingerprint"]), at, &d)?;
    }
    if item["closed"].is_number() && kind == "revoke" {
        return Ok(());
    }
    if item["closed"].is_number() && kind == "archived" {
        item["status"] = json!("archived");
        put(c, "incidents", a, id, at, &item)?;
        item["decision_change"] = json!(true);
        item["context_only"] = json!(true);
        return log(c, a, item, at);
    }
    if matches!(kind, "resolved" | "archived") {
        return close(c, a, &mut item, kind, at);
    }
    item["status"] = json!(if kind == "revoke" { "pending" } else { kind });
    item["excepted"] = json!(kind == "temporary");
    put(c, "incidents", a, id, at, &item)?;
    item["decision_change"] = json!(true);
    item["reopen"] = json!(reopen);
    log(c, a, item, at)
}
pub fn metrics(c: &Connection, a: &str) -> R<Value> {
    let mut counts = json!({});
    let mut by_rule = json!({});
    let mut total = 0i64;
    let mut n = 0;
    let mut incidents=sql(c.prepare("SELECT json_extract(body,'$.status'),json_extract(body,'$.opened'),json_extract(body,'$.closed') FROM incidents WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT 1024"))?;
    let mut stream = sql(incidents.query([a]))?;
    while let Some(row) = sql(stream.next())? {
        let status = sql(row.get::<_, Option<String>>(0))?.unwrap_or_default();
        counts[&status] = json!(counts[&status].as_i64().unwrap_or_default() + 1);
        if status == "resolved" {
            if let Some(closed) = sql(row.get::<_, Option<i64>>(2))? {
                total += closed - sql(row.get::<_, Option<i64>>(1))?.unwrap_or_default();
                n += 1;
            }
        }
    }
    let mut decisions=sql(c.prepare("SELECT json_extract(body,'$.rule'),json_extract(body,'$.decision') FROM user_decisions WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT 1024"))?;
    let mut stream = sql(decisions.query([a]))?;
    while let Some(row) = sql(stream.next())? {
        let rule = sql(row.get::<_, Option<String>>(0))?.unwrap_or_default();
        let decision = sql(row.get::<_, Option<String>>(1))?.unwrap_or_default();
        let count = &mut by_rule[rule][decision];
        *count = json!(count.as_i64().unwrap_or_default() + 1);
    }
    let event_count: i64 = sql(c.query_row(
        "SELECT count(*) FROM (SELECT 1 FROM security_events WHERE asset=?1 LIMIT 2048)",
        [a],
        |row| row.get(0),
    ))?;
    let sent:i64=sql(c.query_row("SELECT count(*) FROM (SELECT body FROM deliveries WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT 512) WHERE json_type(body,'$.sent')='true'",[a],|r|r.get(0)))?;
    Ok(
        json!({"states":counts,"rules":by_rule,"notifications":sent,"mean_seconds":if n>0{Some(total/n)}else{None},"events":event_count}),
    )
}

// Cache is valid only for the exact publication which computed it. Older writers,
// rotations, owner decisions and delivery receipts automatically invalidate it.
pub fn refresh_metrics(c: &Connection, a: &str, at: i64) -> R {
    let sequence = freshness::stamp(c)?.map_or(0, |s| s.sequence);
    let metrics = metrics(c, a)?;
    put(
        c,
        "rule_metrics",
        a,
        "current",
        at,
        &json!({"sequence":sequence.saturating_add(1),"data":metrics}),
    )
}
pub fn cached_metrics(c: &Connection, a: &str) -> R<Value> {
    if let Some(stamp) = freshness::stamp(c)? {
        let mut value = last(c, "rule_metrics", a)?;
        if value["sequence"] == stamp.sequence && value["data"].is_object() {
            return Ok(value["data"].take());
        }
    }
    metrics(c, a)
}
