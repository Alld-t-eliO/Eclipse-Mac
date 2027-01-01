//! Adaptive monitoring. Only this local owner interface may change trust.
use crate::{
    audit, guard,
    state::{self, text},
    support::*,
};
use policy::Policy;
use rusqlite::Connection;
use serde_json::{json, Value};
use store::{last, put, rows, sql};
mod agent;
mod baseline;
mod budget;
#[cfg(test)]
mod budget_tests;
mod collect;
mod correlation;
mod delivery;
mod events;
mod learning;
mod policy;
mod projection;
mod recalibration;
mod reviews;
pub(crate) use projection::dashboard;
mod freshness;
mod store;
fn num(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or_default()
}
fn clock() -> i64 {
    jiff::Timestamp::now().as_second()
}
fn random_id() -> R<String> {
    let mut b = [0; 16];
    openssl::rand::rand_bytes(&mut b)?;
    Ok(state::digest(&b)[..32].to_owned())
}
pub(crate) fn host_revision() -> R<String> {
    let known = state::home().join(".ssh/known_hosts");
    crate::ssh::check_file(&known, false)?;
    Ok(state::digest(&state::bytes(&known)?))
}
pub(crate) fn identity(p: &state::Profile, revision: &str) -> String {
    state::digest(format!("{}:{revision}", p.tag).as_bytes())
}
fn profile(a: &str) -> R<state::Profile> {
    let revision = host_revision()?;
    state::read_profiles(false)?
        .into_iter()
        .find(|p| identity(p, &revision) == a)
        .ok_or_else(|| err("Profil ou clés d’hôte modifiés. Nouvelle autorisation requise."))
}
fn can_probe(p: &state::Profile) -> bool {
    probe_account(text(&p.raw["user"]))
}
fn probe_account(user: &str) -> bool {
    !user.is_empty() && user != "0" && !user.eq_ignore_ascii_case("root")
}
fn check_target(a: &str) -> R {
    if a != "mac" {
        crate::network::current(&profile(a)?)?;
    }
    Ok(())
}
fn assets() -> R<Vec<Value>> {
    let mut v = vec![json!({"id":"mac","name":"Mac local"})];
    if let Ok(revision) = host_revision() {
        for p in state::read_profiles(false)? {
            v.push(json!({"id":identity(&p,&revision),"name":p.name,"role":p.raw["role"].as_str().unwrap_or("monitor"),"kind":p.raw["kind"].as_str(),"probe":can_probe(&p)}));
        }
    }
    Ok(v)
}
fn prune(c: &Connection, a: &str, p: &Policy, at: i64) -> R {
    budget::rotate(c, a, p, at)?;
    // Owner decisions and baseline versions are not disposable telemetry.
    for (table, limit) in [
        ("security_events", 2048),
        ("relations", 256),
        ("deliveries", 512),
        ("scans", 20),
    ] {
        let cutoff = at - p.retention * 86400;
        sql(c.execute(
            &format!("DELETE FROM {table} WHERE asset=?1 AND at<?2"),
            rusqlite::params![a, cutoff],
        ))?;
        sql(c.execute(&format!("DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT -1 OFFSET {limit})"),[a]))?;
    }
    sql(c.execute("DELETE FROM incidents WHERE asset=?1 AND at<?2 AND json_extract(body,'$.closed') IS NOT NULL",rusqlite::params![a,at-p.retention*86400]))?;
    sql(c.execute(
        "DELETE FROM exceptions WHERE asset=?1 AND at<?2 AND (json_extract(body,'$.revoked')=1 OR json_extract(body,'$.expires')<=?3)",
        rusqlite::params![a, at - 168 * 3600, at],
    ))?;
    Ok(())
}
mod cycle;
fn collect_one(a: &str, deep: bool, owner: bool) -> R<Value> {
    let plan = store::access(false, owner, false, |c| cycle::Plan::read(c, a, deep))?;
    let reading = plan.probe()?;
    let failure = reading.failure;
    let (view, notify) = store::access(false, owner, true, |c| {
        check_target(a)?;
        reading.publish(c, owner)
    })?;
    if let Some(id) = notify {
        policy::send(a, &id)?;
    }
    if let Some(error) = failure {
        return Err(err(error));
    }
    Ok(view)
}
fn assess_age(i: &mut Value, p: &Policy, now: i64) {
    let minutes = if i["context"].is_string() || i["rule"] == "availability" {
        p.interval
    } else {
        p.deep
    };
    let stale = !(0..=minutes * 120).contains(&(now - num(i, "seen")));
    i["stale"] = json!(stale);
    if i["closed"].is_null() && (stale || i["confidence_reason"].is_null()) {
        i["confidence"] = json!("low");
        i["confidence_reason"] = json!("Preuve ancienne ou qualité initiale inconnue");
    }
}
fn filtered(c: &Connection, a: &str) -> R<Value> {
    let p = Policy::load(c, a)?;
    let mut asset = last(c, "assets", a)?;
    if asset.is_null() {
        asset = json!({"state":"unverified"})
    }
    if p.enabled {
        asset["next_due"] = json!(agent::deadline(&asset, &p, clock()).earliest);
    }
    asset["stale"] = json!(
        num(&asset, "last") == 0
            || !(0..=p.interval * 120).contains(&(clock() - num(&asset, "last")))
    );
    let profile = last(c, "behavior_profiles", a)?;
    let mut versions = rows(c, "baseline_versions", a, 128)?;
    let mut previous: Option<Value> = None;
    for v in versions.iter_mut().rev() {
        let h = v["hashes"].take();
        let empty = json!({});
        let before = previous.as_ref().unwrap_or(&empty);
        let keys = h
            .as_object()
            .unwrap()
            .keys()
            .chain(before.as_object().unwrap().keys())
            .filter(|k| h[*k] != before[*k])
            .collect::<std::collections::BTreeSet<_>>();
        v["changed"] = json!(keys);
        v["approved"] = json!(h.as_object().unwrap().keys().collect::<Vec<_>>());
        previous = Some(h);
    }
    let mut inventory = last(c, "inventory", a)?;
    if let Some(obj) = inventory.as_object_mut() {
        obj.remove("hashes");
    }
    let mut incidents = rows(c, "incidents", a, 512)?;
    let now = clock();
    let mut capacity = budget::status(c, a, &p)?;
    let mut window_samples = 0;
    let mut oldest = now;
    for row in profile["samples"].as_array().into_iter().flatten() {
        let t = num(row, "at");
        if (now - p.window * 86400..=now).contains(&t) {
            window_samples += 1;
            oldest = oldest.min(t);
        }
    }
    capacity["window_samples"] = json!(window_samples);
    capacity["oldest_age"] = json!(now - oldest);
    let mut decisions = rows(c, "user_decisions", a, 256)?;
    let mut exceptions = rows(c, "exceptions", a, 256)?;
    for i in &mut incidents {
        i["revision"] = json!(reviews::revision(i));
        i["diagnostic"] = crate::diagnostics::incident(i, a);
        assess_age(i, &p, now);
        if i["excepted"] == true
            && !exceptions.iter().any(|e| {
                e["incident"] == i["id"]
                    && e["fingerprint"] == i["fingerprint"]
                    && num(e, "expires") > now
                    && e["revoked"] != true
            })
        {
            i["excepted"] = json!(false);
            if i["status"] == "temporary" {
                i["status"] = json!("pending");
            }
        }
    }
    for d in decisions.iter_mut().chain(exceptions.iter_mut()) {
        if let Some(obj) = d.as_object_mut() {
            obj.remove("note");
        }
    }
    Ok(
        json!({"schema":1,"overloaded":agent::overloaded(c)?,"capacity_info":capacity,"asset":asset,"id":a,"policy":p,"versions":versions,"inventory":inventory,
 "scan_states":if a=="mac"{json!(reviews::scan_states(c)?)}else{Value::Null},"relations":rows(c,"relations",a,128)?,"delivery":last(c,"deliveries",a)?["state"],"sequence":freshness::stamp(c)?.map(|s|s.sequence),"incidents":incidents,"events":rows(c,"security_events",a,512)?,"decisions":decisions,"exceptions":exceptions,
 "profile":profile["stats"],"context":profile["context"],"observations":rows(c,"observations",a,96)?,
 "metrics":events::cached_metrics(c,a)?}),
    )
}
fn owner(operation: &str, a: &str) -> R {
    let name = if a == "mac" {
        "Mac local".to_owned()
    } else {
        profile(a)?.name
    };
    guard::private_unlock(&format!("Eclipse · {operation} · {name}"))
}
fn memory_failure(e: &std::io::Error) -> Value {
    let issue = store::Issue::from_error(e);
    let mut result = json!({"schema":1,"memory_error":true,"memory_issue":issue.code(),"policy":Policy::default()});
    if let store::Issue::Keychain(stage, status) = issue {
        result["keychain_stage"] = json!(stage);
        result["keychain_status"] = json!(status);
    }
    result
}
fn action(input: Value) -> R<Value> {
    require(input["schema"] == 1, "Version de requête invalide")?;
    let a = text(&input["asset"]);
    let op = text(&input["op"]);
    let id = text(&input["id"]);
    require(a == "mac" || crate::remote::id(a), "Machine invalide")?;
    let authorize = op == "authorize-memory";
    if (op == "read" || authorize) && (!gui_pipe() || input.get("identity").is_some()) {
        return Err(err("Identité externe non autorisée"));
    }
    if op == "read" || authorize {
        if authorize {
            require(a == "mac", "Autorisation locale uniquement")?;
            owner("Lire la clé et vérifier l’ancre du Trousseau", a)?;
        }
        let machines = assets()?;
        if !machines.iter().any(|m| m["id"] == a) {
            return Ok(
                json!({"schema":1,"id":a,"target_changed":true,"machines":machines,"agent":false,"policy":Policy::default()}),
            );
        }
        let mut data = match store::present().and_then(|exists| {
            if exists {
                store::access(false, authorize, false, |c| filtered(c, a))
            } else {
                Ok(json!({"schema":1,"policy":Policy::default()}))
            }
        }) {
            Ok(v) => v,
            Err(e) => memory_failure(&e),
        };
        data["agent"] = json!(agent::configured()?);
        check_target(a)?;
        data["id"] = json!(a);
        data["machines"] = json!(machines);
        return Ok(data);
    }
    if matches!(op, "report-export" | "report-open") {
        require(gui_pipe(), "Interface requise")?;
        desktop_check()?;
        check_target(a)?;
        audit::record("report-access", true, json!({"action":op,"origin":"gui"}))?;
        return Ok(json!({"ok":true}));
    }
    require(
        gui_pipe(),
        "Modification réservée à l’interface propriétaire",
    )?;
    if op == "recover-memory" {
        require(a == "mac", "Récupération locale uniquement")?;
        let token = store::token()?;
        owner(
            "Réautoriser cette image de surveillance et suspendre les sondes",
            a,
        )?;
        audit::logged("monitor-recovery", json!({"origin":"owner"}), || {
            store::recover(&token)
        })?;
        return Ok(Value::Null);
    }
    let label = match op {
        "audit" => "Consulter le rapport confidentiel",
        "approve" => "Valider les catégories de confiance",
        "restore" => "Restaurer la référence",
        "revoke" => "Révoquer la validation",
        "configure" => "Modifier la supervision et les autorisations",
        "reset" => "Effacer le profil appris",
        "recalibrate" => "Recalibrer une métrique sur trois mesures vérifiées",
        "undo" => "Restaurer le profil appris",
        "scan-decision" => "Qualifier un constat du dernier contrôle local",
        "decision" => "Enregistrer une décision de sécurité",
        "install" => "Installer la supervision au prochain démarrage",
        "uninstall" => "Retirer la supervision",
        _ => return Err(err("Opération interdite")),
    };
    require(
        a == "mac" || !matches!(op, "install" | "uninstall" | "scan-decision"),
        "Action locale uniquement",
    )?;
    owner(label, a)?;
    audit::logged(
        "monitor-change",
        json!({"action":op,"origin":"owner"}),
        || {
            check_target(a)?;
            if matches!(op, "install" | "uninstall") {
                agent::configure(op == "install")?;
                return Ok(Value::Null);
            }
            let at = clock();
            if op == "audit" && store::present()? {
                return collect_one(a, true, true);
            }
            store::access(matches!(op, "configure" | "audit"), true, true, |c| {
                check_target(a)?;
                match op {
                    "configure" => {
                        let p: Policy = serde_json::from_value(input["policy"].clone())?;
                        p.validate()?;
                        require(
                            p.mode != "custom"
                                || (!p.levels.is_empty()
                                    && p.levels.iter().all(|l| {
                                        matches!(
                                            l.as_str(),
                                            "INFORMATION"
                                                | "REVIEW"
                                                | "SUSPICIOUS"
                                                | "CRITICAL"
                                                | "UNKNOWN"
                                        )
                                    })
                                    && p.confidence
                                        .iter()
                                        .all(|v| matches!(v.as_str(), "low" | "medium" | "high"))),
                            "Filtres de notifications invalides",
                        )?;
                        require(
                            !p.enabled || a == "mac" || can_probe(&profile(a)?),
                            "Compte non privilégié requis",
                        )?;
                        budget::rotate(c, a, &p, at)?;
                        budget::validate(c, a, &p)?;
                        delivery::configure(c, a, &p, at)?;
                        put(c, "monitoring_settings", a, "current", at, &json!(p))?;
                        put(
                            c,
                            "notification_preferences",
                            a,
                            "current",
                            at,
                            &json!({"mode":p.mode,"muted":p.muted}),
                        )?;
                    }
                    "audit" => {}
                    "approve" | "restore" | "revoke" => baseline::select(
                        c,
                        a,
                        op,
                        id,
                        &serde_json::from_value::<Vec<String>>(input["keys"].clone())?,
                        at,
                    )?,
                    "reset" | "undo" => learning::change(c, a, op == "undo", at)?,
                    "recalibrate" => recalibration::approve(c, a, &input, at)?,
                    "scan-decision" => reviews::scan_decision(c, &input, at)?,
                    "decision" => {
                        reviews::check_revision(c, a, &input)?;
                        events::decide(
                            c,
                            a,
                            id,
                            text(&input["decision"]),
                            input["note"].as_str().unwrap_or_default(),
                            num(&input, "hours"),
                            at,
                        )?
                    }
                    _ => return Err(err("Action refusée")),
                }
                Ok(())
            })?;
            if op == "audit" {
                collect_one(a, true, true)
            } else {
                Ok(Value::Null)
            }
        },
    )
}
#[cfg(target_os = "macos")]
fn gui_pipe() -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut path = [0u8; 4096];
    let n =
        unsafe { libc::proc_pidpath(libc::getppid(), path.as_mut_ptr().cast(), path.len() as u32) };
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    n > 0
        && unsafe { libc::fstat(1, &mut st) } == 0
        && st.st_mode & libc::S_IFMT == libc::S_IFIFO
        && std::env::current_exe().is_ok_and(|p| {
            p.ends_with("Contents/MacOS/eclipse-engine")
                && p.with_file_name("Eclipse").as_os_str().as_bytes() == &path[..n as usize]
                && p.ancestors()
                    .nth(3)
                    .and_then(|v| v.to_str())
                    .is_some_and(|app| {
                        run(
                            "/usr/bin/codesign",
                            &["--verify", "--strict", "--deep", app],
                        )
                        .is_ok()
                    })
        })
}
#[cfg(not(target_os = "macos"))]
fn gui_pipe() -> bool {
    false
}
pub fn dispatch() -> R {
    use std::io::Read;
    let mut b = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take(16385).read_to_end(&mut b)?;
    require(b.len() <= 16384, "Requête trop grande")?;
    if let Some(frame) = b.strip_prefix(b"EAP1") {
        require(frame.len() > 32 && gui_pipe(), "Canal privé requis")?;
        let (key, body) = frame.split_at(32);
        let input: Value = serde_json::from_slice(body)?;
        if input == json!({"schema":1,"op":"channel"}) {
            return sealed_output(key, b"EAP1", std::io::stdout().lock());
        }
        require(input["op"] == "audit", "Commande incorrecte")?;
        let reply = match action(input) {
            Ok(v) => v,
            Err(e) => {
                let issue = store::Issue::from_error(&e);
                if !issue.public_failure() {
                    return Err(e);
                }
                json!({"error":issue.to_string()})
            }
        };
        let clear = zeroize::Zeroizing::new(serde_json::to_vec(&reply)?);
        return sealed_output(key, &clear, std::io::stdout().lock());
    }
    let input: Value = serde_json::from_slice(&b)?;
    require(input["op"] != "audit", "Canal privé requis")?;
    let response = action(input);
    let value=response.unwrap_or_else(|e|{
        let issue=store::Issue::from_error(&e);
        if issue.public_failure(){
           json!({"error":issue.to_string()})
        }else{ json!({"error":"Accès refusé ou opération indisponible. Vérifie Touch ID, le profil, le stockage et la date du relevé."}) }
    });
    serde_json::to_writer(std::io::stdout().lock(), &value)?;
    Ok(())
}
pub fn tick() -> R {
    agent::tick()
}
pub fn summary() -> R<String> {
    if !store::present()? {
        return Ok("Centre de sécurité non initialisé. Utiliser Sécurité dans Eclipse.".into());
    }
    store::access(false, false, false, |c| {
        let mut lines = vec![format!(
            "Mémoire authentifiée · génération {}",
            freshness::stamp(c)?.map_or(0, |s| s.sequence)
        )];
        for target in assets()? {
            let a = text(&target["id"]);
            let v = projection::posture(c, a, projection::Audience::Console)?;
            lines.push(format!(
                "{} · {} · dernier relevé {} · {} incidents",
                text(&target["name"]),
                text(&v["state"]),
                v["last"]
                    .as_i64()
                    .filter(|n| *n > 0)
                    .and_then(|n| jiff::Timestamp::from_second(n).ok())
                    .map(|t| t.to_string())
                    .unwrap_or("non vérifié".into()),
                v["open"]
            ));
            if v["stale"] == true {
                lines.push("Relevé absent ou obsolète".into())
            }
            let p = Policy::load(c, a)?;
            lines.push(format!(
                "Seuils CPU/RAM/disque {}/{}/{} % · rattrapage {}",
                p.limit("cpu"),
                p.limit("ram"),
                p.limit("disk"),
                p.recap
            ));
            let space = budget::status(c, a, &p)?;
            lines.push(format!(
                "Mémoire occupée {} Kio · historique plafonné à {} relevés",
                space["used"].as_i64().unwrap_or_default() / 1024,
                space["effective"]
            ));
            lines.push(format!(
                "{} mesures brutes · {} espacées depuis le suivi · {} Kio disponibles{}",
                space["raw"],
                space["thinned"],
                num(&space, "remaining") / 1024,
                if space["limited"] == true {
                    " · rétention intégrale impossible"
                } else {
                    ""
                }
            ));
            let obs = last(c, "observations", a)?;
            if let Some(admission) = obs["admission"].as_object() {
                for (k, v) in admission {
                    lines.push(format!("{k} · {}", text(v)));
                }
            }
            for r in rows(c, "relations", a, 4)? {
                lines.push(format!(
                    "{} · {} · {}",
                    text(&r["cause"]),
                    text(&r["reason"]),
                    r["rules"]
                ));
            }
            for mut i in rows(c, "incidents", a, 12)? {
                assess_age(&mut i, &p, clock());
                let diag = crate::diagnostics::incident(&i, a);
                lines.push(format!(
                    "{} · {} · {}",
                    text(&diag["source"]),
                    text(&diag["explanation"]),
                    text(&i["status"])
                ));
                lines.push(format!(
                    "Confiance {} · {}",
                    text(&i["confidence"]),
                    text(&i["confidence_reason"])
                ));
                lines.push(format!(
                    "{} · {} · {} · {}",
                    text(&i["level"]),
                    text(&i["rule"]),
                    text(&i["status"]),
                    text(&i["reason"])
                ))
            }
        }
        Ok(lines.join("\n"))
    })
    .map_err(|e| store::Issue::from_error(&e).error())
}

pub fn remember_scan(report: &Value) -> R {
    store::access(true, false, true, |c| {
        let at = clock();
        put(c, "scans", "mac", &random_id()?, at, report)?;
        prune(c, "mac", &Policy::load(c, "mac")?, at)
    })
}
pub fn scans(n: usize) -> R<Vec<Value>> {
    if !store::present()? {
        return Ok(vec![]);
    }
    store::access(false, false, false, |c| rows(c, "scans", "mac", n))
}
pub fn comparison(save: Option<&Value>) -> R<Value> {
    if save.is_none() && !store::present()? {
        return Ok(Value::Null);
    }
    store::access(false, false, save.is_some(), |c| {
        if let Some(v) = save {
            put(c, "scans", "comparison", "current", clock(), v)?;
        }
        last(c, "scans", "comparison")
    })
}
fn desktop_check() -> R {
    let root = state::home().join("Desktop");
    let dir = std::fs::File::open(&root)?;
    use std::os::unix::fs::MetadataExt;
    let m = dir.metadata()?;
    require(
        root.canonicalize()? == root
            && m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0,
        "Bureau non privé",
    )?;
    store::acl(&dir)?;
    let shares: Value = serde_json::from_str(&run("/usr/sbin/sharing", &["-l", "-f", "json"])?)?;
    require(
        shares == json!({}) || shares == json!([]),
        "Partage non exclu",
    )
}
#[cfg(test)]
mod tests;
fn sealed_output(key: &[u8], clear: &[u8], mut out: impl std::io::Write) -> R {
    let mut nonce = [0; 12];
    openssl::rand::rand_bytes(&mut nonce)?;
    let mut tag = [0; 16];
    let ciphertext = openssl::symm::encrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        key,
        Some(&nonce),
        b"EAP1",
        clear,
        &mut tag,
    )?;
    out.write_all(&nonce)?;
    out.write_all(&ciphertext)?;
    out.write_all(&tag)
}
