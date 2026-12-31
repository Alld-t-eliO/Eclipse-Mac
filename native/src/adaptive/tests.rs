use super::*;
fn sample(label: &str, cpu: f64) -> collect::Sample {
    let mut s = collect::Sample::default();
    s.facts.insert("integrity".into(), vec![label.into()]);
    s.metrics.extend([
        ("cpu".into(), cpu),
        ("ram".into(), 35.),
        ("disk".into(), 50.),
    ]);
    s
}
fn db() -> R<Connection> {
    store::connection(None)
}
fn approved(c: &Connection) -> R<String> {
    let first = baseline::observe(
        c,
        "mac",
        sample("PRIVATE_SENTINEL", 20.),
        true,
        1000,
        &Policy::default(),
    )?;
    assert!(last(c, "baselines", "mac")?.is_null());
    assert!(baseline::select(c, "mac", "approve", "bad", &["integrity".into()], 1100).is_err());
    baseline::select(
        c,
        "mac",
        "approve",
        text(&first["id"]),
        &["integrity".into()],
        1100,
    )?;
    Ok(text(&last(c, "baselines", "mac")?["id"]).to_owned())
}
#[test]
fn versioning() -> R {
    let c = db()?;
    let id = approved(&c)?;
    let p = Policy::default();
    let next = baseline::observe(&c, "mac", sample("changed", 20.), true, 1200, &p)?;
    assert_eq!(next["status"]["integrity"], "SUSPICIOUS");
    assert_eq!(last(&c, "baselines", "mac")?["id"], id);
    assert!(last(&c, "baselines", "elsewhere")?.is_null());
    baseline::select(&c, "mac", "revoke", &id, &["integrity".into()], 1300)?;
    assert_eq!(last(&c, "baselines", "mac")?["hashes"], json!({}));
    baseline::select(&c, "mac", "restore", &id, &[], 1400)?;
    assert_eq!(last(&c, "baselines", "mac")?["version"], 3);
    let mut incomplete = sample("unverified", 2.);
    incomplete.missing.insert("integrity".into());
    let r = baseline::observe(&c, "mac", incomplete, true, 1500, &p)?;
    assert_eq!(r["status"]["integrity"], "UNKNOWN");
    assert!(baseline::select(
        &c,
        "mac",
        "approve",
        text(&r["id"]),
        &["integrity".into()],
        1501
    )
    .is_err());
    assert!(!rows(&c, "inventory", "mac", 1)?
        .to_vec()
        .iter()
        .any(|v| v.to_string().contains("PRIVATE_SENTINEL")));
    Ok(())
}
#[test]
fn exceptions_and_correlation() -> R {
    let c = db()?;
    let emit = |t, k| events::detect(&c, "a", t, "listener", "REVIEW", k, "change");
    emit(100, "A")?;
    let id = last(&c, "incidents", "a")?["id"].clone();
    emit(110, "A")?;
    emit(120, "A")?;
    assert_eq!(rows(&c, "security_events", "a", 10)?.len(), 2);
    events::decide(&c, "a", text(&id), "temporary", "maintenance", 1, 150)?;
    emit(180, "A")?;
    assert_eq!(last(&c, "incidents", "a")?["excepted"], true);
    emit(4000, "A")?;
    assert_eq!(last(&c, "incidents", "a")?["excepted"], false);
    events::decide(&c, "a", text(&id), "temporary", "maintenance", 1, 4100)?;
    emit(4200, "B")?;
    assert_ne!(last(&c, "incidents", "a")?["id"], id);
    assert_eq!(last(&c, "incidents", "a")?["excepted"], false);
    events::detect(&c, "a", 4300, "listener", "NORMAL", "", "")?;
    events::detect(&c, "a", 4400, "listener", "NORMAL", "", "")?;
    assert_eq!(last(&c, "incidents", "a")?["status"], "resolved");
    Ok(())
}
#[test]
fn poison_and_reset() -> R {
    let c = db()?;
    approved(&c)?;
    let p = Policy::default();
    for i in 0..15 {
        baseline::observe(
            &c,
            "mac",
            sample("PRIVATE_SENTINEL", 20.),
            true,
            1200 + 120 * i,
            &p,
        )?;
    }
    let profile = last(&c, "behavior_profiles", "mac")?;
    assert_eq!(profile["stats"]["cpu"]["median"], 20.);
    for i in 0..6 {
        baseline::observe(
            &c,
            "mac",
            sample("PRIVATE_SENTINEL", 60.),
            true,
            3200 + 120 * i,
            &p,
        )?;
    }
    let after = last(&c, "behavior_profiles", "mac")?;
    let cpu_values = |p: &Value| {
        p["samples"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["values"]["cpu"].as_f64())
            .collect::<Vec<_>>()
    };
    assert_eq!(cpu_values(&after), cpu_values(&profile));
    assert_eq!(after["samples"].as_array().unwrap().len(), 21);
    let profile = after;
    baseline::observe(&c, "mac", sample("adversary", 23.), true, 5000, &p)?;
    assert_eq!(last(&c, "observations", "mac")?["learned"], false);
    learning::change(&c, "mac", false, 6000)?;
    assert!(last(&c, "behavior_profiles", "mac")?.is_null());
    learning::change(&c, "mac", true, 6200)?;
    assert_eq!(
        last(&c, "behavior_profiles", "mac")?["samples"],
        profile["samples"]
    );
    Ok(())
}
#[test]
fn critical_and_delivery() -> R {
    let c = db()?;
    let mut s = sample("bad", 99.);
    s.critical.insert("integrity".into());
    let mut p = Policy::default();
    baseline::observe(&c, "mac", s, true, 10000, &p)?;
    assert!(policy::delivery(&c, "mac", &p, 10000)?.is_none());
    events::detect(&c, "mac", 10001, "sip", "CRITICAL", "disabled", "test")?;
    p.mode = "minimal".into();
    let job = policy::delivery(&c, "mac", &p, 10001)?.unwrap();
    put(
        &c,
        "monitoring_settings",
        "mac",
        "current",
        10001,
        &json!(p),
    )?;
    delivery::transmit(&c, "mac", &job, 10001, 12, |_| true)?;
    assert!(policy::delivery(&c, "mac", &p, 10001)?.is_none());
    assert!(policy::delivery(&c, "mac", &p, 20000)?.is_none());
    let data = filtered(&c, "mac")?.to_string();
    assert!(!data.contains("\"hashes\"") && !data.contains("\"facts\""));
    Ok(())
}
#[test]
fn default_deny() {
    assert!(action(json!({"schema":1,"asset":"mac","op":"audit"})).is_err());
    assert!(action(json!({"schema":2,"asset":"mac","op":"read"})).is_err());
    assert!(action(json!({"schema":1,"asset":"mac","op":"grant"})).is_err());
}
#[test]
fn retention_and_recovery() -> R {
    let c = db()?;
    let p = Policy::default();
    baseline::failure(&c, "mac", 100, "timeout")?;
    assert_eq!(last(&c, "assets", "mac")?["state"], "timeout");
    baseline::observe(&c, "mac", sample("ok", 20.), false, 300, &p)?;
    baseline::observe(&c, "mac", sample("ok", 20.), false, 400, &p)?;
    assert_eq!(last(&c, "incidents", "mac")?["status"], "resolved");
    prune(&c, "mac", &p, 10000000)?;
    assert!(rows(&c, "observations", "mac", 1)?.is_empty());
    Ok(())
}

#[test]
fn no_script_authority() {
    for op in [
        "read",
        "audit",
        "configure",
        "approve",
        "reset",
        "decision",
        "install",
        "report-open",
        "report-export",
    ] {
        assert!(action(json!({"asset":"mac","op":op,"schema":1,"identity":"owner"})).is_err());
    }
}
#[test]
fn changed_identity_invalidates_permit() -> R {
    let c = db()?;
    for (t, name) in [(100, "one"), (101, "one")] {
        events::detect(&c, "a", t, "service", "REVIEW", name, "test")?;
    }
    let i = last(&c, "incidents", "a")?;
    events::decide(&c, "a", text(&i["id"]), "temporary", "test", 1, 102)?;
    events::detect(&c, "a", 103, "service", "REVIEW", "two", "test")?;
    events::detect(&c, "a", 104, "service", "REVIEW", "one", "test")?;
    assert_eq!(last(&c, "incidents", "a")?["excepted"], false);
    assert!(rows(&c, "security_events", "a", 30)?
        .iter()
        .all(|e| e["level"] != "NORMAL"));
    Ok(())
}

fn count_profile(c: &Connection, k: &str) -> R<usize> {
    let p = last(c, "behavior_profiles", "mac")?;
    Ok(p["samples"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["values"][k].is_number())
        .count())
}
#[test]
fn disk_boundary_independent() -> R {
    for disk in [89., 90., 97.] {
        let c = db()?;
        approved(&c)?;
        for n in 0..15 {
            let mut s = sample("PRIVATE_SENTINEL", 20.);
            s.metrics.insert("disk".into(), disk);
            baseline::observe(&c, "mac", s, true, 1300 + n * 120, &Policy::default())?;
        }
        assert_eq!(count_profile(&c, "cpu")?, 15);
        assert_eq!(count_profile(&c, "ram")?, 15);
        assert_eq!(count_profile(&c, "disk")?, if disk < 90. { 15 } else { 0 });
    }
    Ok(())
}
#[test]
fn partial_and_untrusted() -> R {
    let c = db()?;
    approved(&c)?;
    let mut p: Policy = serde_json::from_value(json!({"threshold":80}))?;
    assert_eq!(p.limit("cpu"), 80);
    p.ram_limit = Some(55);
    p.disk_limit = Some(99);
    p.cpu_limit = Some(60);
    p.validate()?;
    for n in 0..3 {
        let mut s = sample("PRIVATE_SENTINEL", 20.);
        s.metrics.insert("disk".into(), 92.);
        if n == 0 {
            s.metrics.remove("ram");
        } else {
            s.metrics
                .insert("ram".into(), if n == 1 { f64::NAN } else { 56. });
        }
        baseline::observe(&c, "mac", s, true, 1300 + n * 120, &p)?;
    }
    baseline::observe(&c, "mac", sample("changed", 20.), true, 1800, &p)?;
    assert_eq!(count_profile(&c, "cpu")?, 3);
    assert_eq!(count_profile(&c, "disk")?, 3);
    assert_eq!(count_profile(&c, "ram")?, 0);
    Ok(())
}
#[test]
fn quiet_two_hours_then_restart() -> R {
    let mut c = db()?;
    let p = Policy {
        mode: "advanced".into(),
        muted: 17200,
        ..Policy::default()
    };
    put(&c, "monitoring_settings", "mac", "current", 9999, &json!(p))?;
    for t in (10000..17200).step_by(900) {
        for k in ["sip", "firewall"] {
            events::detect(
                &c,
                "mac",
                t,
                k,
                if t == 10000 { "SUSPICIOUS" } else { "CRITICAL" },
                "id",
                "SECRET",
            )?;
        }
        assert!(delivery::plan(&c, "mac", &p, t, 10)?.is_none());
    }
    let image = sql(c.serialize(rusqlite::MAIN_DB))?;
    let reopened = store::connection(Some(&image))?;
    drop(image);
    c = reopened;
    let first = delivery::plan(&c, "mac", &p, 17200, 12)?.unwrap();
    let job = last(&c, "deliveries", "mac")?;
    assert_eq!(job["state"], "planned");
    assert_eq!(job["recap"], true);
    assert_eq!(job["events"].as_array().unwrap().len(), 2);
    delivery::transmit(&c, "mac", &first, 17200, 12, |msg| {
        assert!(!msg.contains("SECRET"));
        false
    })?;
    assert_eq!(last(&c, "deliveries", "mac")?["state"], "failed");
    assert!(delivery::plan(&c, "mac", &p, 18100, 12)?.is_none());
    let retry = delivery::plan(&c, "mac", &p, 20800, 13)?.unwrap();
    delivery::transmit(&c, "mac", &retry, 20800, 13, |msg| {
        msg.contains("prioritaire")
    })?;
    assert_eq!(last(&c, "deliveries", "mac")?["sent"], true);
    events::detect(&c, "mac", 25000, "sip", "CRITICAL", "id", "SECRET")?;
    assert!(delivery::plan(&c, "mac", &p, 25000, 15)?.is_none());
    Ok(())
}
#[test]
fn quiet_closed_disabled_or_changed() -> R {
    for mode in ["closed", "disabled", "optout", "escalated"] {
        let c = db()?;
        let mut p = Policy {
            mode: "advanced".into(),
            quiet_from: 22,
            quiet_to: 7,
            recap: mode != "optout",
            ..Policy::default()
        };
        events::detect(&c, "mac", 10000, "sip", "SUSPICIOUS", "id", "change")?;
        assert!(delivery::plan(&c, "mac", &p, 10000, 23)?.is_none());
        match mode {
            "closed" => {
                for at in [11000, 12000] {
                    events::detect(&c, "mac", at, "sip", "NORMAL", "", "")?;
                }
            }
            "disabled" => {
                p.mode = "silent".into();
                delivery::configure(&c, "mac", &p, 13000)?;
                p.mode = "advanced".into()
            }
            "escalated" => {
                events::detect(&c, "mac", 12000, "sip", "CRITICAL", "id", "aggravation")?
            }
            _ => {}
        }
        assert!(delivery::plan(&c, "mac", &p, 13000, 1)?.is_none());
        assert_eq!(
            delivery::plan(&c, "mac", &p, 50000, 9)?.is_some(),
            mode == "escalated"
        );
    }
    Ok(())
}
#[test]
fn impact_is_not_evidence() -> R {
    let c = db()?;
    let proof = events::Evidence {
        reliable: true,
        fresh: true,
        consistent: true,
        complete: true,
        compared: true,
        ..Default::default()
    };
    for t in 0..4 {
        events::detect(&c, "mac", t, "sip", "CRITICAL", "x", "partial")?;
    }
    assert_eq!(last(&c, "incidents", "mac")?["confidence"], "low");
    for level in ["CRITICAL", "INFORMATION"] {
        events::observe(
            &c,
            "mac",
            if level == "CRITICAL" { 10 } else { 20 },
            "sip",
            level,
            ("x", "confirmed"),
            proof,
        )?;
        let i = last(&c, "incidents", "mac")?;
        assert_eq!(i["confidence"], "high");
        assert_eq!(i["level"], level);
    }
    assert_eq!(
        events::Evidence {
            fresh: false,
            ..proof
        }
        .rating()
        .0,
        "low"
    );
    assert_eq!(
        events::Evidence {
            compared: false,
            ..proof
        }
        .rating()
        .0,
        "medium"
    );
    Ok(())
}
#[test]
fn causal_scope() -> R {
    let c = db()?;
    let p = Policy {
        correlation_minutes: 2,
        ..Policy::default()
    };
    for (a, k) in [("mac", "cpu"), ("b", "ram"), ("mac", "listener")] {
        events::detect(
            &c,
            a,
            100,
            k,
            "REVIEW",
            &format!("load:{k}:compilation"),
            "test",
        )?;
    }
    correlation::evaluate(&c, "mac", 100, &p, "compilation")?;
    assert!(last(&c, "relations", "mac")?.is_null());
    events::detect(
        &c,
        "mac",
        300,
        "ram",
        "REVIEW",
        "load:ram:compilation",
        "test",
    )?;
    correlation::evaluate(&c, "mac", 300, &p, "compilation")?;
    assert!(last(&c, "relations", "mac")?.is_null());
    events::detect(
        &c,
        "mac",
        301,
        "cpu",
        "REVIEW",
        "load:cpu:compilation",
        "test",
    )?;
    correlation::evaluate(&c, "mac", 301, &p, "normal")?;
    assert!(last(&c, "relations", "mac")?.is_null());
    correlation::evaluate(&c, "mac", 301, &p, "compilation")?;
    assert_eq!(
        last(&c, "relations", "mac")?["rules"],
        json!(["cpu", "ram"])
    );
    let mut s = sample("test", 20.);
    s.metrics.insert("disk".into(), 95.);
    s.metrics.insert("backup_failures".into(), 2.);
    baseline::observe(&c, "mac", s, false, 1000, &p)?;
    assert_eq!(last(&c, "relations", "mac")?["cause"], "Stockage");
    Ok(())
}

#[test]
fn shared_components_and_maintenance() -> R {
    let c = db()?;
    let mut s = sample("system", 10.);
    s.facts
        .insert("ssh".into(), vec!["Remote Login: On".into()]);
    s.facts
        .insert("process".into(), vec!["0 /usr/sbin/sshd".into()]);
    assert!(!correlation::ssh_sources(&s));
    s.facts
        .insert("listener".into(), vec!["sshd 0 *:22".into()]);
    assert!(correlation::ssh_sources(&s));
    for k in ["ssh", "process", "listener", "integrity"] {
        events::detect(&c, "mac", 100, k, "SUSPICIOUS", "id", "test")?;
    }
    correlation::component(&c, "mac", 100)?;
    assert_eq!(last(&c, "relations", "mac")?["cause"], "Service SSH");
    correlation::evaluate(&c, "mac", 100, &Policy::default(), "normal")?;
    assert_eq!(
        last(&c, "relations", "mac")?["cause"],
        "Configuration sensible"
    );
    for k in ["failed_services", "running_services"] {
        events::detect(&c, "b", 200, k, "REVIEW", "count", "test")?;
    }
    correlation::evaluate(&c, "b", 200, &Policy::default(), "normal")?;
    assert!(last(&c, "relations", "b")?.is_null());
    correlation::evaluate(
        &c,
        "b",
        200,
        &Policy {
            maintenance: 201,
            ..Policy::default()
        },
        "maintenance",
    )?;
    assert_eq!(last(&c, "relations", "b")?["cause"], "Maintenance");
    Ok(())
}
#[test]
fn user_disable_cancels_dispatch() -> R {
    let c = db()?;
    let p = Policy {
        mode: "minimal".into(),
        ..Policy::default()
    };
    events::detect(&c, "mac", 5000, "sip", "CRITICAL", "id", "test")?;
    let job = delivery::plan(&c, "mac", &p, 5000, 10)?.unwrap();
    delivery::configure(&c, "mac", &Policy::default(), 5001)?;
    delivery::transmit(&c, "mac", &job, 5001, 10, |_| panic!("disabled"))?;
    assert_eq!(last(&c, "deliveries", "mac")?["state"], "cancelled");
    assert!(delivery::plan(&c, "mac", &p, 20000, 14)?.is_none());
    Ok(())
}

fn disk_sample(cpu: f64, disk: f64) -> collect::Sample {
    let mut s = sample("system", cpu);
    s.metrics.insert("disk".into(), disk);
    s
}
#[test]
fn ten_alternating_observations() -> R {
    let c = db()?;
    let p = Policy {
        mode: "advanced".into(),
        ..Policy::default()
    };
    put(&c, "monitoring_settings", "mac", "current", 1, &json!(p))?;
    let mut ids = std::collections::BTreeSet::new();
    for n in 0..10 {
        let t = 10000 + n * 900;
        baseline::observe(
            &c,
            "mac",
            disk_sample(if n % 2 == 0 { 5. } else { 20. }, 97.),
            false,
            t,
            &p,
        )?;
        let i = events::active(&c, "mac", "disk")?.unwrap();
        ids.insert(text(&i["id"]).to_owned());
        if let Some(job) = delivery::plan(&c, "mac", &p, t, 12)? {
            delivery::transmit(&c, "mac", &job, t, 12, |_| true)?;
        }
    }
    let i = events::active(&c, "mac", "disk")?.unwrap();
    let sent = rows(&c, "deliveries", "mac", 32)?.len();
    println!(
        "ids={} count={} opened={} level={} sent={sent}",
        ids.len(),
        i["count"],
        i["opened"],
        i["level"]
    );
    assert_eq!(ids.len(), 1);
    assert_eq!(i["count"], 10);
    assert_eq!(i["opened"], 10000);
    assert_eq!(i["level"], "REVIEW");
    assert_eq!(sent, 1);
    let history = rows(&c, "security_events", "mac", 32)?;
    assert_eq!(history.len(), 10);
    for (n, e) in history.iter().rev().enumerate() {
        assert_eq!(e["context"], if n % 2 == 0 { "repos" } else { "normal" });
        assert_eq!(e["id"], i["id"]);
    }
    Ok(())
}

#[test]
fn week_of_quarter_hour_samples() -> R {
    let c = db()?;
    let p = Policy {
        mode: "advanced".into(),
        capacity: 256,
        muted: 17200,
        ..Policy::default()
    };
    put(&c, "monitoring_settings", "mac", "current", 1, &json!(p))?;
    let mut ids = std::collections::BTreeSet::new();
    let mut sent = 0;
    for n in 0..(7 * 96) {
        let at = 10000 + n * 900;
        let mut s = disk_sample([5., 20., 80.][n as usize % 3], 97.);
        if n % 7 == 6 {
            s.context = "compilation".into();
        }
        baseline::observe(&c, "mac", s, false, at, &p)?;
        let i = events::active(&c, "mac", "disk")?.unwrap();
        assert_eq!(i["count"], n + 1);
        assert_eq!(i["opened"], 10000);
        ids.insert(text(&i["id"]).to_owned());
        if let Some(job) = delivery::plan(&c, "mac", &p, at, 12)? {
            assert_eq!(at, 17200);
            assert_eq!(last(&c, "deliveries", "mac")?["recap"], true);
            delivery::transmit(&c, "mac", &job, at, 12, |_| {
                sent += 1;
                true
            })?;
        }
        prune(&c, "mac", &p, at)?;
    }
    assert_eq!(sent, 1);
    assert_eq!(ids.len(), 1);
    assert_eq!(rows(&c, "observations", "mac", 1000)?.len(), 256);
    assert_eq!(events::metrics(&c, "mac")?["events"], 672);
    assert_eq!(last(&c, "incidents", "mac")?["level"], "REVIEW");
    Ok(())
}
#[test]
fn simultaneous_load_and_recurrence() -> R {
    let c = db()?;
    let p = Policy::default();
    let mut ids = std::collections::BTreeMap::new();
    for n in 0..5 {
        let mut s = disk_sample(95., 93. + n as f64);
        s.metrics.insert("ram".into(), 94.);
        if n % 2 == 1 {
            s.context = "compilation".into();
        }
        baseline::observe(&c, "mac", s, false, 1000 + n * 120, &p)?;
        for rule in ["disk", "ram", "cpu"] {
            let i = events::active(&c, "mac", rule)?.unwrap();
            assert_eq!(i["count"], n + 1);
            assert_eq!(ids.entry(rule).or_insert(i["id"].clone()), &i["id"]);
        }
    }
    assert_eq!(rows(&c, "incidents", "mac", 10)?.len(), 3);
    assert_eq!(
        last(&c, "relations", "mac")?["rules"],
        json!(["cpu", "ram"])
    );
    events::decide(&c, "mac", text(&ids["disk"]), "temporary", "test", 1, 1500)?;
    for t in [1600, 1700] {
        baseline::observe(&c, "mac", disk_sample(5., 50.), false, t, &p)?;
    }
    assert!(events::active(&c, "mac", "disk")?.is_none());
    baseline::observe(&c, "mac", disk_sample(20., 97.), false, 1800, &p)?;
    let i = events::active(&c, "mac", "disk")?.unwrap();
    assert_ne!(ids["disk"], i["id"]);
    assert_eq!(i["count"], 1);
    assert_eq!(i["excepted"], false);
    Ok(())
}
#[test]
fn escalation_and_opposite_deviation() -> R {
    let c = db()?;
    let mut id = Value::Null;
    for (n, level) in ["REVIEW", "REVIEW", "SUSPICIOUS", "CRITICAL"]
        .iter()
        .enumerate()
    {
        let at = 1000 + n as i64;
        let evidence = events::Evidence {
            context: Some(if n % 2 == 0 { "repos" } else { "normal" }),
            ..Default::default()
        };
        events::observe(
            &c,
            "mac",
            at,
            "disk",
            level,
            ("load:disk:high", "fixture"),
            evidence,
        )?;
        let i = events::active(&c, "mac", "disk")?.unwrap();
        if n == 0 {
            id = i["id"].clone();
        }
        assert_eq!(id, i["id"]);
        assert_eq!(i["count"], n + 1);
        if n > 0 {
            assert_eq!(i["level"], *level);
        }
    }
    let e = events::Evidence {
        context: Some("normal"),
        ..Default::default()
    };
    events::observe(
        &c,
        "mac",
        1100,
        "swap",
        "REVIEW",
        ("load:swap:high", "test"),
        e,
    )?;
    let old = events::active(&c, "mac", "swap")?.unwrap();
    events::decide(&c, "mac", text(&old["id"]), "temporary", "test", 1, 1101)?;
    events::observe(
        &c,
        "mac",
        1200,
        "swap",
        "REVIEW",
        ("load:swap:low", "test"),
        e,
    )?;
    let new = events::active(&c, "mac", "swap")?.unwrap();
    assert_ne!(new["id"], old["id"]);
    assert_eq!(new["excepted"], false);
    assert_eq!(last(&c, "exceptions", "mac")?["revoked"], true);
    Ok(())
}

fn disk_training(c: &Connection, p: &Policy) -> R {
    approved(c)?;
    for n in 0..15 {
        let mut s = sample("PRIVATE_SENTINEL", 20.);
        s.metrics.insert("disk".into(), 85.);
        baseline::observe(c, "mac", s, true, 10000 + n * 900, p)?;
    }
    Ok(())
}
#[test]
fn unexplained_drop() -> R {
    let c = db()?;
    let p = Policy {
        mode: "advanced".into(),
        ..Policy::default()
    };
    put(&c, "monitoring_settings", "mac", "current", 1, &json!(p))?;
    disk_training(&c, &p)?;
    for n in 0..6 {
        let t = 23500 + n * 900;
        let mut s = sample("PRIVATE_SENTINEL", 20.);
        s.metrics.insert("disk".into(), 60.);
        baseline::observe(&c, "mac", s, true, t, &p)?;
        if let Some(id) = delivery::plan(&c, "mac", &p, t, 12)? {
            delivery::transmit(&c, "mac", &id, t, 12, |_| true)?;
        }
    }
    let incident = events::active(&c, "mac", "disk")?.unwrap();
    println!(
        "disk={} admissions={} sent={} reason={}",
        incident["level"],
        count_profile(&c, "disk")? - 15,
        rows(&c, "deliveries", "mac", 32)?.len(),
        incident["reason"]
    );
    assert_eq!(incident["level"], "REVIEW");
    assert_eq!(count_profile(&c, "disk")?, 15);
    assert_eq!(rows(&c, "deliveries", "mac", 32)?.len(), 1);
    Ok(())
}

fn shift(c: &Connection, p: &Policy, t: i64, cpu: f64, disk: f64, context: &str) -> R {
    let mut s = sample("PRIVATE_SENTINEL", cpu);
    s.metrics.insert("disk".into(), disk);
    s.context = context.into();
    baseline::observe(c, "mac", s, true, t, p)?;
    Ok(())
}
fn confirm(c: &Connection, k: &str, cause: &str, t: i64) -> R {
    let i = events::active(c, "mac", k)?.unwrap();
    recalibration::approve(
        c,
        "mac",
        &json!({"rule":k,"cause":cause,"id":i["id"],"seen":i["seen"],"note":"test"}),
        t,
    )
}
#[test]
fn confirmed_cleanup_and_undo() -> R {
    for cause in ["cleanup", "rotation", "uninstall"] {
        let c = db()?;
        let p = Policy {
            mode: "advanced".into(),
            ..Policy::default()
        };
        put(&c, "monitoring_settings", "mac", "current", 1, &json!(p))?;
        disk_training(&c, &p)?;
        let base = last(&c, "baselines", "mac")?;
        for n in 0..6 {
            let t = 23500 + n * 900;
            shift(&c, &p, t, 20., 60., "")?;
            assert!(delivery::plan(&c, "mac", &p, t, 12)?.is_none());
            if n == 1 {
                assert!(confirm(&c, "disk", cause, t).is_err());
            }
            if n == 2 {
                assert!(confirm(&c, "disk", "backup", t).is_err());
                assert!(confirm(&c, "disk", cause, t + 1801).is_err());
                confirm(&c, "disk", cause, t + 1)?;
            }
        }
        assert_eq!(count_profile(&c, "disk")?, 6);
        assert_eq!(
            last(&c, "behavior_profiles", "mac")?["stats"]["disk"]["count"],
            6
        );
        assert_eq!(count_profile(&c, "cpu")?, 21);
        assert_eq!(last(&c, "baselines", "mac")?, base);
        assert!(events::active(&c, "mac", "disk")?.is_none());
        assert_eq!(last(&c, "incidents", "mac")?["cause"], cause);
        learning::change(&c, "mac", true, 29000)?;
        assert_eq!(count_profile(&c, "disk")?, 15);
        shift(&c, &p, 30000, 5., 60., "")?;
        assert!(events::active(&c, "mac", "disk")?.is_some());
    }
    Ok(())
}

#[test]
fn rising_volume_and_habits() -> R {
    for (cause, ctx) in [("installation", ""), ("backup", "sauvegarde")] {
        let c = db()?;
        let p = Policy::default();
        approved(&c)?;
        for i in 0..15 {
            shift(&c, &p, 10000 + i * 900, 20., 50., "")?;
        }
        for n in 0..3 {
            shift(&c, &p, 23500 + n * 900, 45., 75., ctx)?;
        }
        confirm(&c, "disk", cause, 25301)?;
        if ctx.is_empty() {
            confirm(&c, "cpu", "habit", 25302)?;
        }
        shift(&c, &p, 26200, 45., 75., ctx)?;
        assert_eq!(count_profile(&c, "disk")?, 4);
        assert_eq!(
            count_profile(&c, "cpu")?,
            4 + if ctx.is_empty() { 0 } else { 15 }
        );
        shift(&c, &p, 27100, 45., 97., ctx)?;
        assert!(confirm(&c, "disk", cause, 27101).is_err());
    }
    Ok(())
}

#[test]
fn deletion_signals_and_maintenance() -> R {
    for scenario in ["integrity", "backup", "maintenance", "missing", "unstable"] {
        let c = db()?;
        let mut p = Policy::default();
        disk_training(&c, &p)?;
        if scenario == "maintenance" {
            p.maintenance = 30000;
        }
        for n in 0..4 {
            let mut s = sample(
                if scenario == "integrity" {
                    "altered"
                } else {
                    "PRIVATE_SENTINEL"
                },
                20.,
            );
            s.metrics.insert(
                "disk".into(),
                if scenario == "unstable" {
                    55. + n as f64 * 2.
                } else {
                    40.
                },
            );
            if scenario == "missing" {
                s.metrics.insert("ram".into(), f64::NAN);
            }
            if scenario == "backup" {
                s.metrics.insert("backup_failures".into(), 1.);
            }
            baseline::observe(&c, "mac", s, true, 23500 + n * 900, &p)?;
        }
        assert!(confirm(&c, "disk", "cleanup", 26201).is_err());
        assert_eq!(count_profile(&c, "disk")?, 15);
        let i = events::active(&c, "mac", "disk")?.unwrap();
        if matches!(scenario, "integrity" | "backup") {
            assert_eq!(i["level"], "SUSPICIOUS");
            assert!(!rows(&c, "relations", "mac", 1)?.is_empty());
            assert!(
                events::decide(&c, "mac", text(&i["id"]), "temporary", "test", 1, 26201).is_err()
            );
        } else {
            assert_eq!(i["level"], "REVIEW");
        }
    }
    Ok(())
}

#[test]
fn load_falls_and_io_stops() -> R {
    let c = db()?;
    approved(&c)?;
    let p = Policy::default();
    let mut counter = 0.;
    for n in 0..18 {
        let high = n < 15;
        let mut s = sample("PRIVATE_SENTINEL", if high { 55. } else { 20. });
        counter += if high { 900. * 1024. * 100. } else { 0. };
        for k in ["rx", "tx", "disk_MB"] {
            s.metrics.insert(
                k.into(),
                if k == "disk_MB" {
                    counter / 1048576.
                } else {
                    counter
                },
            );
        }
        for k in ["ram", "swap"] {
            s.metrics.insert(k.into(), if high { 70. } else { 25. });
        }
        baseline::observe(&c, "mac", s, true, 10000 + n * 900, &p)?;
    }
    for k in ["cpu", "ram", "swap"] {
        assert_eq!(
            events::active(&c, "mac", k)?.unwrap()["level"],
            "INFORMATION"
        );
        assert_eq!(count_profile(&c, k)?, 15);
    }
    for k in ["rx_KiBs", "tx_KiBs", "disk_MB_KiBs"] {
        assert_eq!(events::active(&c, "mac", k)?.unwrap()["level"], "REVIEW");
    }
    Ok(())
}

#[test]
fn persistent_shift_across_windows() -> R {
    for days in [7, 30, 90] {
        let c = db()?;
        let p = Policy {
            interval: 360,
            window: days,
            retention: days,
            capacity: 256,
            mode: "advanced".into(),
            ..Policy::default()
        };
        put(&c, "monitoring_settings", "mac", "current", 1, &json!(p))?;
        disk_training(&c, &p)?;
        let mut id = None;
        let mut sent = 0;
        for n in 0..=days * 4 {
            let t = 23500 + n * 21600;
            shift(
                &c,
                &p,
                t,
                [5., 20., 80.][n as usize % 3],
                60.,
                if n % 5 == 1 { "compilation" } else { "" },
            )?;
            let i = events::active(&c, "mac", "disk")?.unwrap();
            assert_eq!(id.get_or_insert(i["id"].clone()), &i["id"]);
            assert_eq!(i["count"], n + 1);
            if let Some(ticket) = delivery::plan(&c, "mac", &p, t, 12)? {
                delivery::transmit(&c, "mac", &ticket, t, 12, |_| true)?;
                sent += 1;
            }
            prune(&c, "mac", &p, t)?;
        }
        let observations = rows(&c, "observations", "mac", 4096)?;
        assert!(
            observations.len() <= 256
                && observations
                    .iter()
                    .all(|o| num(o, "at") >= 23500 + (days - p.retention) * 86400)
        );
        assert_eq!(count_profile(&c, "disk")?, 0);
        assert_eq!(
            last(&c, "behavior_profiles", "mac")?["anchors"]["volume"]["disk"],
            85.
        );
        assert_eq!(sent, 1);
        println!("{days}d retained={} sent={sent}", observations.len());
    }
    Ok(())
}

#[test]
fn anchor_survives_gap_after_twelfth_sample() -> R {
    let c = db()?;
    approved(&c)?;
    let p = Policy::default();
    for i in 0..12 {
        shift(&c, &p, 10000 + i * 900, 20., 85., "")?;
    }
    let stats = last(&c, "behavior_profiles", "mac")?;
    assert_eq!(stats["stats"]["disk"]["count"], 12);
    assert_eq!(stats["anchors"]["volume"]["disk"], 85.);
    shift(&c, &p, 10000 + 10 * 86400, 80., 60., "compilation")?;
    assert_eq!(count_profile(&c, "disk")?, 0);
    assert!(events::active(&c, "mac", "disk")?.is_some());
    Ok(())
}

#[test]
fn scoped_review_revocation_and_escalation() -> R {
    let c = db()?;
    let a = "mac";
    let base = approved(&c)?;
    let p = Policy {
        mode: "advanced".into(),
        ..Policy::default()
    };
    let t = clock() - 20;
    let emit =
        |n, level, identity| events::detect(&c, a, t + n, "listener", level, identity, "écoute");
    emit(0, "REVIEW", "A")?;
    emit(1, "REVIEW", "A")?;
    let event = filtered(&c, a)?["incidents"][0].clone();
    let id = text(&event["id"]);
    let input =
        json!({"id":id,"revision":event["revision"],"rule":"listener","decision":"legitimate"});
    reviews::check_revision(&c, a, &input)?;
    assert!(reviews::check_revision(&c, "b", &input).is_err());
    events::decide(&c, a, id, "legitimate", "private reason", 0, t + 2)?;
    assert!(reviews::check_revision(&c, a, &input).is_err());
    emit(3, "REVIEW", "A")?;
    assert_eq!(
        events::active(&c, a, "listener")?.unwrap()["status"],
        "legitimate"
    );
    assert!(delivery::plan(&c, a, &p, t + 3, 12)?.is_none());
    assert!(!filtered(&c, a)?.to_string().contains("private reason"));
    assert_eq!(last(&c, "baselines", a)?["id"], base);
    events::decide(&c, a, id, "revoke", "test", 0, t + 4)?;
    assert!(delivery::plan(&c, a, &p, t + 4, 12)?.is_some());
    events::decide(&c, a, id, "false_positive", "test", 0, t + 5)?;
    emit(6, "SUSPICIOUS", "A")?;
    let i = events::active(&c, a, "listener")?.unwrap();
    assert_eq!(i["status"], "pending");
    assert_eq!(i["id"], id);
    assert_eq!(last(&c, "user_decisions", a)?["decision"], "escalated");
    events::decide(&c, a, id, "watch", "test", 0, t + 7)?;
    events::decide(&c, a, id, "legitimate", "test", 0, t + 8)?;
    emit(9, "SUSPICIOUS", "B")?;
    let i = events::active(&c, a, "listener")?.unwrap();
    assert_ne!(i["id"], id);
    assert_eq!(i["status"], "pending");
    assert_eq!(
        last(&c, "user_decisions", a)?["decision"],
        "identity_changed"
    );
    emit(10, "CRITICAL", "B")?;
    assert!(events::decide(&c, a, text(&i["id"]), "legitimate", "test", 0, t + 11).is_err());
    assert_eq!(last(&c, "baselines", a)?["id"], base);
    Ok(())
}
#[test]
fn scan_verdict_is_snapshot_only() -> R {
    let c = db()?;
    let mut report = json!({"created_at":"A","findings":[{"id":"mac.network.enabled.1","title":"network","level":"REVIEW","detail":"PRIVATE_SENTINEL"}]});
    let id = crate::inspection::reference(&report, 0);
    let mut input =
        json!({"id":id,"decision":"legitimate","previous":"pending","note":"CONFIDENTIAL"});
    put(&c, "scans", "mac", "a", 1, &report)?;
    reviews::scan_decision(&c, &input, 2)?;
    assert!(reviews::scan_decision(&c, &input, 3).is_err());
    assert_eq!(filtered(&c, "mac")?["scan_states"][&id], "legitimate");
    assert!(!filtered(&c, "mac")?.to_string().contains("CONFIDENTIAL"));
    assert!(!filtered(&c, "other")?.to_string().contains(&id));
    input["decision"] = json!("revoke");
    input["previous"] = json!("legitimate");
    reviews::scan_decision(&c, &input, 4)?;
    report["created_at"] = json!("B");
    put(&c, "scans", "mac", "b", 5, &report)?;
    assert!(reviews::scan_decision(&c, &input, 6).is_err());
    assert!(reviews::scan_states(&c)?
        .get(&crate::inspection::reference(&report, 0))
        .is_none());
    Ok(())
}
#[test]
fn diagnostics_are_scoped_and_conservative() -> R {
    let c = db()?;
    for user in ["", "ROOT", "root", "0"] {
        assert!(!probe_account(user))
    }
    assert!(probe_account("operator"));
    baseline::failure(&c, "nas", 100, "Droits insuffisants")?;
    let v = filtered(&c, "nas")?;
    assert_eq!(v["incidents"][0]["level"], "UNKNOWN");
    assert_eq!(v["incidents"][0]["stale"], true);
    assert!(v["incidents"][0]["diagnostic"]["risk"].is_null());
    assert!(filtered(&c, "mac")?["incidents"]
        .as_array()
        .unwrap()
        .is_empty());
    let f = json!({"title":"PRIVATE_SENTINEL","level":"WARNING","detail":"secret"});
    let d = crate::diagnostics::finding(&f);
    assert!(!d.to_string().contains("PRIVATE_SENTINEL") && d["expected"].is_null());
    let d = crate::diagnostics::activity("script-begin", Some(true));
    assert!(text(&d["next"]).contains("fin"));
    assert!(
        crate::diagnostics::finding(&json!({"title":"network","level":"REVIEW"}))["risk"]
            .is_string()
    );
    Ok(())
}
#[test]
fn threshold_crossing_reopens_same_incident() -> R {
    let c = db()?;
    let p = Policy::default();
    approved(&c)?;
    for n in 0..2 {
        shift(&c, &p, 1100 + n * 120, 20., 91., "")?;
    }
    let i = events::active(&c, "mac", "disk")?.unwrap();
    events::decide(&c, "mac", text(&i["id"]), "legitimate", "test", 0, 1230)?;
    shift(&c, &p, 1340, 20., 92., "")?;
    assert_eq!(
        events::active(&c, "mac", "disk")?.unwrap()["status"],
        "legitimate"
    );
    shift(&c, &p, 1460, 20., 98., "")?;
    let j = events::active(&c, "mac", "disk")?.unwrap();
    assert_eq!(j["id"], i["id"]);
    assert_eq!(j["status"], "pending");
    Ok(())
}

#[test]
fn legacy_policy_roundtrip_and_isolated_reset() -> R {
    let c = db()?;
    let legacy = json!({"threshold":83,"mode":"balanced","learning":false});
    put(&c, "monitoring_settings", "alpha", "current", 100, &legacy)?;
    let mut p = Policy::load(&c, "alpha")?;
    assert_eq!(p.limit("cpu"), 83);
    assert!(!p.learning);
    p.disk_limit = Some(99);
    p.validate()?;
    put(
        &c,
        "monitoring_settings",
        "alpha",
        "current",
        101,
        &json!(p),
    )?;
    let restored = Policy::load(&c, "alpha")?;
    assert_eq!((restored.limit("ram"), restored.limit("disk")), (83, 99));
    assert_eq!(restored.mode, "balanced");
    assert_eq!(Policy::load(&c, "beta")?.mode, "silent");
    p.interval = 0;
    assert!(p.validate().is_err());
    p.interval = 15;
    p.quiet_to = 24;
    assert!(p.validate().is_err());
    put(
        &c,
        "monitoring_settings",
        "alpha",
        "current",
        102,
        &json!(Policy::default()),
    )?;
    let reset = Policy::load(&c, "alpha")?;
    assert!(!reset.enabled && reset.mode == "silent");
    Ok(())
}

#[test]
fn contradictory_evidence_cannot_imply_a_verified_difference() {
    let e = json!({"rule":"firewall","level":"CRITICAL","evidence":"observed","consistent":false,"compared":true});
    let d = crate::diagnostics::incident(&e, "alpha");
    assert!(d["risk"].is_null() && d["expected"].is_null());
    assert!(text(&d["source"]).contains("SSH"));
    assert!(reviews::escalation(
        &json!({"status":"legitimate","level":"INFORMATION","assessed":"REVIEW"}),
        "REVIEW",
        false,
        None
    ));
}
