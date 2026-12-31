//! Explanatory links, never an authorization, a suppression or a destructive merge.
use super::*;
const LEVELS: [&str; 6] = [
    "NORMAL",
    "INFORMATION",
    "UNKNOWN",
    "REVIEW",
    "SUSPICIOUS",
    "CRITICAL",
];
fn relate(c: &Connection, a: &str, at: i64, cause: &str, reason: &str, members: &[Value]) -> R {
    let ids = members.iter().map(|m| text(&m["id"])).collect::<Vec<_>>();
    let rules = members.iter().map(|m| text(&m["rule"])).collect::<Vec<_>>();
    let group = state::digest(format!("{a}:{cause}:{}", ids.join(":")).as_bytes());
    let level = members
        .iter()
        .filter_map(|m| LEVELS.iter().position(|v| m["level"] == *v))
        .max()
        .unwrap_or(2);
    let confidence = if members.iter().any(|v| v["confidence"] == "low") {
        "low"
    } else {
        "medium"
    };
    let id = state::digest(format!("{group}:{level}:{confidence}").as_bytes());
    let exists: bool = sql(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM relations WHERE asset=?1 AND id=?2)",
        [a, &id],
        |r| r.get(0),
    ))?;
    if !exists {
        put(
            c,
            "relations",
            a,
            &id,
            at,
            &json!({"id":id,"group":group,"at":at,"cause":cause,"rules":rules,"members":ids,"reason":reason,"level":LEVELS[level],"confidence":confidence}),
        )?;
        sql(c.execute("DELETE FROM relations WHERE asset=?1 AND rowid IN (SELECT rowid FROM relations WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT -1 OFFSET 256)",[a]))?;
    }
    Ok(())
}
pub fn network(c: &Connection, a: &str, now: i64) -> R {
    if let Some(item) = events::active(c, "mac", "connectivity")? {
        relate(
            c,
            a,
            now,
            "Réseau local",
            "Contrôle distant reporté pendant la perte de connectivité du Mac.",
            &[item],
        )?;
    }
    Ok(())
}
pub fn concerning(c: &Connection, a: &str) -> R<bool> {
    sql(c.query_row("SELECT EXISTS(SELECT 1 FROM active_rules r JOIN incidents i ON i.asset=r.asset AND i.id=r.incident WHERE r.asset=?1 AND r.rule!='disk' AND json_extract(i.body,'$.level') IN ('CRITICAL','SUSPICIOUS'))",[a],|r|r.get(0)))
}
pub fn evaluate(c: &Connection, a: &str, now: i64, p: &Policy, context: &str) -> R {
    for (cause, reason, keys) in [
        (
            "Compilation",
            "Compilateur observé et pics de ressources simultanés.",
            &["cpu", "ram", "disk_MB_KiBs"][..],
        ),
        (
            "Stockage",
            "Saturation observée et échecs de copies locales dans la fenêtre.",
            &["disk", "backup_failures"][..],
        ),
        (
"Baisse du stockage",
"Baisse et indices concomitants. Vérifier les sauvegardes et l’intégrité avant de conclure à une suppression.",
&["disk","backup_failures","integrity","persistence","ssh","firewall","gatekeeper","sip","filevault"][..]),
(
            "Maintenance",
            "Fenêtre déclarée et variation de disponibilité des services.",
            &[
                "failed_services",
                "running_services",
                "service",
                "running_containers",
            ][..],
        ),
        (
            "Configuration sensible",
            "Plusieurs contrôles critiques ou empreintes sensibles ont changé. Cause à examiner.",
            &[
                "integrity",
                "persistence",
                "ssh",
                "firewall",
                "gatekeeper",
                "sip",
                "filevault",
            ][..],
        ),
    ] {
        if (cause == "Compilation" && context != "compilation")
            || (cause == "Maintenance" && p.maintenance <= now)
        {
            continue;
        }
        let mut related = vec![];
        for k in keys {
            if let Some(item) = events::active(c, a, k)? {
                if !(0..=p.correlation_minutes * 60).contains(&(now - num(&item, "seen")))
                    || num(&item, "clear") > 0
                    || item["level"] == "UNKNOWN"
                {
                    continue;
                }
                if cause=="Baisse du stockage" && *k!="backup_failures" && !matches!(text(&item["level"]),"CRITICAL"|"SUSPICIOUS"){continue;}
if cause == "Configuration sensible"
                    && !matches!(text(&item["level"]), "CRITICAL" | "SUSPICIOUS")
                {
                    continue;
                }
                if cause == "Compilation"
                    && events::metric_context(&item, a, k) != Some("compilation")
                {
                    continue;
                }
                if cause == "Stockage" && *k == "disk" && item["saturated"] != true {
                    continue;
                }
                related.push(item);
            }
        }
        if cause=="Baisse du stockage" && !related.iter().any(|m|m["rule"]=="disk" && m["decrease"]==true){continue;}
        if related.len() >= 2 && related.iter().any(|m| num(m, "seen") == now) {
            relate(c, a, now, cause, reason, &related)?;
        }
    }
    Ok(())
}

// A process name alone is not evidence that remote login is enabled.
pub fn ssh_sources(s: &collect::Sample) -> bool {
    let any = |k: &str, pred: fn(&str) -> bool| {
        !s.missing.contains(k)
            && s.facts
                .get(k)
                .is_some_and(|rows| rows.iter().any(|r| pred(r)))
    };
    any("ssh", |v| v.trim().eq_ignore_ascii_case("Remote Login: On"))
        && any("process", |v| {
            v.split_whitespace().nth(1) == Some("/usr/sbin/sshd")
        })
        && any("listener", |v| {
            v.split_whitespace().next() == Some("sshd") && v.ends_with(":22")
        })
}
pub fn component(c: &Connection, a: &str, at: i64) -> R {
    let mut items = Vec::new();
    for k in ["ssh", "listener", "process"] {
        if let Some(i) = events::active(c, a, k)? {
            if num(&i, "seen") == at && i["level"] != "UNKNOWN" && num(&i, "clear") == 0 {
                items.push(i);
            }
        }
    }
    if items.len() > 1 && items.iter().any(|i| i["rule"] == "ssh") {
        relate(c,a,at,"Service SSH","Accès distant actif, processus système sshd et écoute TCP 22 observés ensemble. Vérifier les changements des catégories associées.",&items)?;
    }
    Ok(())
}
