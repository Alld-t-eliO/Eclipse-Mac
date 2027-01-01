//! Transactional, per-rule outbox. Only an acknowledged system request consumes a signal.
use super::*;
const TABLE: &str = "notification_preferences";
fn queue(c: &Connection, a: &str) -> R<Value> {
    let raw:String=sql(c.query_row("SELECT COALESCE((SELECT body FROM notification_preferences WHERE asset=?1 AND id='outbox'),'{}')",[a],|r|r.get(0)))?;
    serde_json::from_str::<Value>(&raw)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| err("File de notifications invalide"))
}
fn save(c: &Connection, a: &str, q: &Value, at: i64) -> R {
    if &queue(c, a)? == q {
        return Ok(());
    }
    put(c, TABLE, a, "outbox", at, q)
}
pub fn track(c: &Connection, a: &str, e: &Value, at: i64) -> R {
    if e["context_only"] == true {
        return Ok(());
    }
    let mut q = queue(c, a)?;
    let k = text(&e["rule"]);
    let old = &q[k];
    let closed = e["closed"].is_number();
    if e["excepted"] == true || reviews::accepted(e) || (closed && e["level"] != "NORMAL") {
        q.as_object_mut().unwrap().remove(k);
    } else if !closed && old["id"] == e["id"] && old["level"] == e["level"] {
        q[k]["confidence"] = e["confidence"].clone();
    } else {
        q[k] = json!({"event":e["event"],"id":e["id"],"level":e["level"],"confidence":e["confidence"],"rule":k,"at":at,"deferred":false});
    }
    save(c, a, &q, at)
}
pub fn configure(c: &Connection, a: &str, p: &Policy, at: i64) -> R {
    let mut q = queue(c, a)?;
    q.as_object_mut()
        .unwrap()
        .retain(|_, e| p.matches(e) && (p.recap || e["deferred"] != true));
    save(c, a, &q, at)
}
pub fn delivery(c: &Connection, a: &str, p: &Policy, at: i64) -> R<Option<String>> {
    plan(c, a, p, at, jiff::Zoned::now().hour() as i64)
}
pub(super) fn plan(c: &Connection, a: &str, p: &Policy, at: i64, h: i64) -> R<Option<String>> {
    let mut q = queue(c, a)?;
    let allowed = p.allowed(at, h);
    let map = q.as_object_mut().unwrap();
    map.retain(|_, e| {
        if !p.matches(e) {
            return false;
        }
        if !allowed {
            e["deferred"] = json!(true);
        }
        e["deferred"] != true || (p.recap && e["level"] != "NORMAL")
    });
    save(c, a, &q, at)?;
    if !allowed {
        return Ok(None);
    }
    let previous = last(c, "deliveries", a)?;
    if !previous.is_null() && at - num(&previous, "at") < p.cooldown * 60 {
        return Ok(None);
    }
    let due = p.digest > 0 && at - num(&previous, "summary") >= p.digest * 86400;
    let total = if due {
        rows(c, "security_events", a, 512)?
            .iter()
            .filter(|e| {
                e["context_only"] != true && num(e, "at") > at - p.digest * 86400 && p.matches(e)
            })
            .count()
    } else {
        0
    };
    let mut pending = q.as_object().unwrap().values().collect::<Vec<_>>();
    pending.sort_by_key(|e| e["level"] != "CRITICAL");
    if pending.is_empty() && total == 0 {
        return Ok(None);
    }
    let id = random_id()?;
    let ids = pending.iter().map(|e| &e["event"]).collect::<Vec<_>>();
    let recap = pending.iter().any(|e| e["deferred"] == true);
    put(
        c,
        "deliveries",
        a,
        &id,
        at,
        &json!({"id":id,"at":at,"summary":num(&previous,"summary"),"total":total,"events":ids,"recap":recap,"state":"planned","policy":state::digest(&serde_json::to_vec(p)?),"sent":false}),
    )?;
    Ok(Some(id))
}
fn prepare(c: &Connection, a: &str, id: &str, at: i64, h: i64) -> R<Option<String>> {
    let p = Policy::load(c, a)?;
    let job = last(c, "deliveries", a)?;
    if job["id"] != id || job["state"] != "planned" {
        return Ok(None);
    }
    let mut q = queue(c, a)?;
    let ids = job["events"]
        .as_array()
        .ok_or_else(|| err("File invalide"))?;
    let map = q.as_object_mut().unwrap();
    let items = map
        .values()
        .filter(|e| ids.contains(&e["event"]) && p.matches(e))
        .collect::<Vec<_>>();
    let valid = job["policy"] == state::digest(&serde_json::to_vec(&p)?)
        && p.allowed(at, h)
        && items.len() == ids.len()
        && (p.recap || job["recap"] != true)
        && (p.digest > 0 || job["total"] == 0);
    let critical = items.iter().any(|e| e["level"] == "CRITICAL");
    let msg = if critical {
        "Événement prioritaire. Consultez le centre de sécurité."
    } else if job["total"] != 0 {
        "Bilan disponible dans le centre de sécurité."
    } else {
        "Consultez le centre de sécurité."
    };
    let body = if job["recap"] == true {
        format!("Reprise · {} signalement(s). {msg}", items.len())
    } else if num(&job, "total") > 0 {
        format!("Bilan · {} événement(s). {msg}", num(&job, "total"))
    } else {
        msg.to_owned()
    };
    Ok(valid.then_some(body))
}

fn finish(c: &Connection, a: &str, id: &str, at: i64, result: Option<bool>) -> R {
    let mut job = last(c, "deliveries", a)?;
    if job["id"] != id || job["state"] != "planned" {
        return Ok(());
    }
    let ids = job["events"]
        .as_array()
        .ok_or_else(|| err("File invalide"))?;
    let mut q = queue(c, a)?;
    let map = q.as_object_mut().ok_or_else(|| err("File invalide"))?;
    let ok = result == Some(true);
    let valid = result.is_some();
    if ok {
        map.retain(|_, e| !ids.contains(&e["event"]));
        save(c, a, &q, at)?;
        if job["total"] != 0 {
            job["summary"] = json!(at);
        }
    }
    job["state"] = json!(if ok {
        "sent"
    } else if valid {
        "failed"
    } else {
        "cancelled"
    });
    job["sent"] = json!(ok);
    job["at"] = json!(at);
    put(c, "deliveries", a, id, at, &job)
}

#[cfg(test)]
pub(super) fn transmit(
    c: &Connection,
    a: &str,
    id: &str,
    at: i64,
    h: i64,
    send: impl FnOnce(&str) -> bool,
) -> R {
    let result = prepare(c, a, id, at, h)?.as_deref().map(send);
    finish(c, a, id, at, result)
}
pub fn send(a: &str, id: &str) -> R {
    // Only the creator of this random reservation may submit it, once. A crash
    // leaves it unconfirmed and eligible for a new plan only after cooldown.
    let body = store::access(false, false, false, |c| {
        prepare(c, a, id, clock(), jiff::Zoned::now().hour() as i64)
    })?;
    let result = body.map(|message| {
        run(
            "/usr/bin/osascript",
            &[
                "-e",
                &format!("display notification \"{message}\" with title \"Eclipse\""),
            ],
        )
        .is_ok()
    });
    store::access(false, false, true, |c| finish(c, a, id, clock(), result))
}
