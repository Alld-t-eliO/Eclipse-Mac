use super::*;
use std::fs;
const LABEL: &str = "local.eclipse.monitor";
fn file() -> std::path::PathBuf {
    state::home()
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"))
}
fn manifest() -> R<Vec<u8>> {
    crate::scheduler::agent_manifest(LABEL, "--monitor-tick")
}
pub fn configured() -> R<bool> {
    let path = file();
    match path.symlink_metadata() {
        Ok(_) => {
            let file = regular_input(&path)?;
            use std::os::unix::fs::MetadataExt;
            let m = file.metadata()?;
            require(
                m.uid() == unsafe { libc::geteuid() }
                    && m.mode() & 0o077 == 0
                    && m.nlink() == 1
                    && state::bytes(&path)? == manifest()?,
                "Agent différent",
            )?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
pub fn configure(enable: bool) -> R {
    let p = file();
    private(p.parent().unwrap())?;
    let _lock = lock(&store::root().join("agent"))?;
    require(configured()? != enable, "État inchangé")?;
    if enable {
        let exe = crate::scheduler::installed();
        require(exe.canonicalize()? == exe, "Commande liée")?;
        crate::scheduler::verify_pair()?;
        crate::scheduler::same_engine(&exe, &std::env::current_exe()?)?;
        use std::io::Write;
        let mut t = tempfile::NamedTempFile::new_in(p.parent().unwrap())?;
        t.write_all(&manifest()?)?;
        t.as_file().sync_all()?;
        t.persist_noclobber(&p).map_err(|e| e.error)?;
    } else {
        fs::remove_file(p)?;
    }
    Ok(())
}
pub(super) const LIMIT_PER_TICK: usize = 20;
const WINDOW: u64 = 180;
fn next_wave<T>(
    plans: &mut std::collections::VecDeque<T>,
    remaining: usize,
    deep: impl Fn(&T) -> bool,
) -> Option<(T, Option<T>)> {
    if remaining == 0 {
        return None;
    }
    let first = plans.pop_front()?;
    let other = if remaining == 1 {
        None
    } else if deep(&first) {
        plans
            .iter()
            .position(|v| !deep(v))
            .and_then(|i| plans.remove(i))
    } else {
        plans.pop_front()
    };
    Some((first, other))
}
pub(super) fn overloaded(c: &Connection) -> R<bool> {
    let slots:f64=sql(c.query_row("SELECT COALESCE(sum(5.0/json_extract(body,'$.interval')),0.0) FROM monitoring_settings WHERE json_extract(body,'$.enabled')=1",[],|row|row.get(0)))?;
    Ok(slots > LIMIT_PER_TICK as f64)
}
// Only consider deadlines inside this bounded activation. Legacy and failed
// attempts keep the conservative finish-based delay.
#[derive(Clone, Copy, Debug)]
pub(super) struct Deadline {
    pub nominal: i64,
    pub earliest: i64,
}
pub(super) fn deadline(v: &Value, p: &Policy, now: i64) -> Deadline {
    let period = p.interval * 60;
    let finish = num(v, "attempt");
    let start = num(v, "started");
    let failures = num(v, "failures").clamp(0, 4);
    let valid = start > 0 && start <= finish && num(v, "finished") == finish;
    let base = if valid && failures == 0 {
        start
    } else {
        finish
    };
    let earliest = if finish == 0 {
        now
    } else {
        base.saturating_add(period * (1 << failures))
    }
    .max(p.pause);
    let slot = num(v, "next_slot");
    let nominal = if valid && failures == 0 && num(v, "period") == period && slot > 0 {
        slot.min(earliest)
    } else {
        earliest
    };
    Deadline { nominal, earliest }
}
fn due(v: &Value, p: &Policy, now: i64) -> bool {
    p.enabled && p.pause <= now && deadline(v, p, now).earliest <= now
}
fn eligible(v: &Value, p: &Policy, now: i64) -> bool {
    p.enabled && p.pause <= now && deadline(v, p, now).earliest < now + WINDOW as i64
}
pub(super) fn stamp(v: &mut Value, p: &Policy, when: Deadline, start: i64, end: i64) {
    let period = p.interval * 60;
    let lag = start.saturating_sub(when.nominal).max(0);
    v["scheduled"] = json!(when.nominal);
    v["started"] = json!(start);
    v["finished"] = json!(end);
    v["late_seconds"] = json!(lag);
    v["period"] = json!(period);
    v["next_slot"] = json!(start.saturating_add(period - lag % period));
}
fn connectivity(raw: &str) -> Option<bool> {
    if raw.lines().any(|l| {
        l.trim()
            .strip_prefix("Network interfaces:")
            .is_some_and(|s| !s.trim().is_empty())
    }) {
        Some(true)
    } else if raw.contains("No IPv4 states found") && raw.contains("No IPv6 states found") {
        Some(false)
    } else {
        None
    }
}
fn link(c: &Connection, ids: &[&str], online: bool, now: i64) -> R {
    events::detect(
        c,
        "mac",
        now,
        "connectivity",
        if online { "NORMAL" } else { "UNKNOWN" },
        "network",
        "Connectivité locale absente · contrôles distants reportés",
    )?;
    if !online {
        for a in ids {
            let p = Policy::load(c, a)?;
            let mut v = last(c, "assets", a)?;
            if !due(&v, &p, now) {
                continue;
            }
            // Local link loss did not start an SSH probe. Keep the true last
            // attempt and retry when connectivity returns, without duplicate rows.
            if v["state"] == "Réseau local indisponible" {
                continue;
            }
            v["network_deferred"] = json!(now);
            v["trusted"] = json!(false);
            v["state"] = json!("Réseau local indisponible");
            correlation::network(c, a, now)?;
            put(c, "assets", a, "current", now, &v)?;
        }
    }
    Ok(())
}
pub fn tick() -> R {
    if !configured()? || !store::present()? {
        return Ok(());
    }
    crate::scheduler::check_install()?;
    let _lock = lock(&store::root().join("worker"))?;
    let now = clock();
    let targets = assets()?;
    let path = store::root().join("memory.sealed");
    use std::os::unix::fs::MetadataExt;
    // Early cancellation hint only. The transaction always revalidates the targets.
    let marker = || path.symlink_metadata().map(|m| (m.dev(), m.ino()));
    let initial = marker()?;
    let mut plans = store::access(false, false, false, |c| {
        let mut plans = Vec::new();
        for target in &targets {
            let a = text(&target["id"]);
            let v = last(c, "assets", a)?;
            let p = Policy::load(c, a)?;
            if eligible(&v, &p, now) {
                plans.push(cycle::Plan::new(
                    c,
                    a,
                    now - num(&v, "deep") >= p.deep * 60,
                    p,
                    &v,
                )?);
            }
        }
        Ok(plans)
    })?;
    if plans.is_empty() {
        return Ok(());
    }
    plans.sort_by_key(|p| (p.when.earliest, p.attempt));
    let ids: Vec<String> = plans
        .iter()
        .filter(|p| p.asset != "mac")
        .map(|p| p.asset.clone())
        .collect();
    let online = if ids.is_empty() {
        None
    } else {
        let mut cmd = std::process::Command::new("/usr/sbin/scutil");
        cmd.arg("--nwi");
        capture(cmd, &[], 3).ok().and_then(|v| connectivity(&v))
    };
    if online == Some(false) {
        plans.retain(|p| p.asset == "mac");
    }
    let mut readings = Vec::new();
    let mut pending = std::collections::VecDeque::from(plans);
    let began = std::time::Instant::now();
    while let Some((first, other)) =
        next_wave(&mut pending, LIMIT_PER_TICK - readings.len(), |p| p.deep)
    {
        let ready = other.as_ref().map_or(first.when.earliest, |p| {
            first.when.earliest.max(p.when.earliest)
        });
        let delay = ready.saturating_sub(clock()).max(0) as u64;
        if began.elapsed().as_secs() + delay >= WINDOW {
            break;
        }
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_secs(delay));
        }
        if clock() < ready || !configured()? {
            return Ok(());
        }
        if began.elapsed().as_secs() >= WINDOW
            || !(0..WINDOW as i64).contains(&(clock() - now))
            || marker()? != initial
        {
            break;
        }
        if let Some(other) = other {
            std::thread::scope(|scope| {
                let handle = std::thread::Builder::new().spawn_scoped(scope, move || other.probe());
                readings.push(first.probe());
                if let Ok(worker) = handle {
                    readings.push(
                        worker
                            .join()
                            .unwrap_or_else(|_| Err(err("Sonde interrompue"))),
                    );
                }
            });
        } else {
            readings.push(first.probe());
        }
    }
    let results = store::access(false, false, true, |c| {
        require(configured()?, "Supervision interrompue")?;
        if let Some(online) = online {
            let current: Vec<_> = ids
                .iter()
                .map(String::as_str)
                .filter(|a| !online && check_target(a).is_ok())
                .collect();
            link(c, &current, online, now)?;
        }
        let mut results = Vec::new();
        for reading in readings {
            let result = reading.and_then(|reading| {
                check_target(&reading.plan.asset)?;
                if !(0..reading.plan.policy.interval * 60).contains(&(clock() - reading.at)) {
                    return Err(store::Issue::Stale.error());
                }
                publish_one(c, reading)
            });
            if c.is_autocommit() {
                return Err(result
                    .err()
                    .unwrap_or_else(|| store::Issue::Interrupted.error()));
            }
            results.push(result);
        }
        Ok(results)
    })?;
    let mut degraded = None;
    for outcome in results {
        let result = outcome.and_then(|(a, notify, failure)| {
            if let Some(id) = notify {
                policy::send(&a, &id)?;
            }
            if let Some(reason) = failure {
                return Err(err(reason));
            }
            Ok(())
        });
        let mut details = json!({"origin":"launchd"});
        if let Err(e) = &result {
            let issue = store::Issue::from_error(e);
            if issue != store::Issue::Storage {
                details["reason"] = json!(issue.to_string());
                degraded = Some(issue);
            }
        }
        audit::record("monitor-tick", result.is_ok(), details)?;
    }
    if let Some(issue) = degraded {
        return Err(issue.error());
    }
    Ok(())
}
pub(super) fn publish_one(
    c: &Connection,
    r: cycle::Reading,
) -> R<(String, Option<String>, Option<&'static str>)> {
    let a = r.plan.asset.clone();
    let failure = r.failure;
    sql(c.execute_batch("SAVEPOINT machine"))?;
    let finish = |stmt: &str| -> R {
        if let Err(e) = sql(c.execute_batch(stmt)) {
            // The outer transaction cannot publish a partially reverted machine.
            if !c.is_autocommit() {
                sql(c.execute_batch("ROLLBACK"))?;
            }
            return Err(e);
        }
        Ok(())
    };
    match r.publish(c, false) {
        Ok((_, notify)) => {
            finish("RELEASE machine")?;
            Ok((a, notify, failure))
        }
        Err(e) => {
            if !c.is_autocommit() {
                finish("ROLLBACK TO machine; RELEASE machine")?;
            }
            Err(e)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_and_backoff() {
        let mut p = Policy::default();
        assert!(!due(&Value::Null, &p, 9999));
        p.enabled = true;
        let v = json!({"attempt":100,"failures":2});
        assert!(!due(&v, &p, 1200));
        assert!(due(&v, &p, 5000));
        p.pause = 6000;
        assert!(!due(&v, &p, 5000));
    }
    #[test]
    fn common_failure() -> R {
        assert_eq!(connectivity("No IPv4 states found"), None);
        assert_eq!(
            connectivity("No IPv4 states found\nNo IPv6 states found"),
            Some(false)
        );
        assert_eq!(connectivity("Network interfaces: en0"), Some(true));
        let c = store::connection(None)?;
        for a in ["one", "two"] {
            put(
                &c,
                "monitoring_settings",
                a,
                "current",
                1,
                &json!({"enabled":true}),
            )?;
        }
        link(&c, &["one", "two"], false, 1000)?;
        assert_eq!(
            last(&c, "relations", "one")?["members"],
            last(&c, "relations", "two")?["members"]
        );
        assert_eq!(last(&c, "relations", "one")?["cause"], "Réseau local");
        let deferred = last(&c, "assets", "one")?;
        assert_eq!(num(&deferred, "attempt"), 0);
        assert_eq!(num(&deferred, "network_deferred"), 1000);
        link(&c, &["one", "two"], false, 1100)?;
        assert_eq!(rows(&c, "incidents", "mac", 10)?.len(), 1);
        for at in [1200, 1200, 1300] {
            link(&c, &["one", "two"], true, at)?;
        }
        assert_eq!(last(&c, "incidents", "mac")?["closed"], 1300);
        Ok(())
    }
    #[test]
    fn separate_agent() {
        let m = String::from_utf8(manifest().unwrap()).unwrap();
        assert!(m.contains("--monitor-tick") && !m.contains("--scheduled-tick"));
    }
}

#[test]
fn fleet_simulation() {
    // Historical finish-based control for comparison with cadence_tests.
    use std::collections::VecDeque;
    for days in [1, 7, 30, 90] {
        for n in [1usize, 5, 10, 25, 50] {
            let mut last = vec![0i64; n];
            let mut deep = last.clone();
            let mut count = last.clone();
            let mut failures = last.clone();
            let mut delays = Vec::new();
            let mut peak = 0;
            let mut batches = 0;
            for tick in 3..=days * 288 {
                if (80..85).contains(&(tick % 288)) {
                    continue;
                } // sleep then link loss
                let now = tick * 300;
                let mut pending = (0..n)
                    .filter_map(|i| {
                        let deadline = last[i] + 900 * (1 << failures[i]);
                        (deadline <= now).then_some((i, now - deep[i] >= 3600, deadline))
                    })
                    .collect::<Vec<_>>();
                pending.sort_by_key(|x| last[x.0]);
                let mut pending = VecDeque::from(pending);
                let mut left = LIMIT_PER_TICK;
                let mut elapsed = 0;
                while elapsed < WINDOW as i64 {
                    let Some((a, b)) = next_wave(&mut pending, left, |x| x.1) else {
                        break;
                    };
                    assert!(!a.1 || !b.is_some_and(|x| x.1));
                    peak = peak.max(1 + usize::from(b.is_some()));
                    let mut duration = 0;
                    for (i, d, deadline) in [Some(a), b].into_iter().flatten() {
                        let slow = (tick + i as i64) % 17 == 0;
                        let cost = if slow {
                            25
                        } else if d {
                            8
                        } else {
                            2
                        };
                        duration = duration.max(cost);
                        failures[i] = if slow { (failures[i] + 1).min(4) } else { 0 };
                        delays.push(now + elapsed - deadline);
                        last[i] = now + elapsed + cost;
                        if d && !slow {
                            deep[i] = last[i]
                        }
                        count[i] += 1;
                        left -= 1;
                    }
                    elapsed += duration;
                }
                if left < LIMIT_PER_TICK {
                    batches += 1;
                }
            }
            delays.sort_unstable();
            assert!(peak <= 2 && *count.iter().min().unwrap() > days * 30);
            println!("fleet {days} {n} delay={}..{} interval={:.1} count={}..{} peak={peak} batches={batches}",delays[delays.len()/2],delays.last().unwrap(),days as f64*1440.*n as f64/delays.len() as f64,count.iter().min().unwrap(),count.iter().max().unwrap());
        }
    }
}

#[cfg(test)]
#[path = "cadence_tests.rs"]
mod cadence_tests;
