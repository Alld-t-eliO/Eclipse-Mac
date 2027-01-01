use super::*;
use std::time::Instant;

#[test]
fn isolated_batch_and_unchanged_commit() -> R {
    let tmp = tempfile::tempdir()?;
    let d = tmp.path().canonicalize()?.join("test");
    private(&d)?;
    let key = [5; 32];
    let r = TestRegistry::default();
    let p = Policy {
        enabled: true,
        ..Policy::default()
    };
    checked(&d, &key, true, &r, None, |c| {
        for a in ["stale", "ok", "offline"] {
            put(c, "monitoring_settings", a, "current", 1, &json!(p))?;
        }
        Ok(())
    })?;
    let original = r.load()?;
    checked(&d, &key, true, &r, None, |_| Ok(()))?;
    assert_eq!(original, r.load()?);
    let plans = checked(&d, &key, false, &r, None, |c| {
        ["stale", "ok", "offline"]
            .iter()
            .map(|a| cycle::Plan::read(c, a, false))
            .collect::<R<Vec<_>>>()
    })?;
    checked(&d, &key, true, &r, None, |c| {
        put(
            c,
            "monitoring_settings",
            "stale",
            "current",
            2,
            &json!(Policy::default()),
        )
    })?;
    checked(&d, &key, true, &r, None, |c| {
        for plan in plans {
            let a = plan.asset.clone();
            let offline = a == "offline";
            let result = agent::publish_one(
                c,
                cycle::Reading {
                    plan,
                    at: 400,
                    sample: (!offline).then_some(collect::Sample::default()),
                    failure: offline.then_some("indisponible"),
                },
            );
            if a == "stale" {
                assert_eq!(Issue::from_error(&result.unwrap_err()), Issue::Stale);
            } else {
                assert_eq!(result?.2.is_some(), offline);
            }
        }
        Ok(())
    })?;
    checked(&d, &key, false, &r, None, |c| {
        assert!(last(c, "assets", "stale")?.is_null());
        assert_eq!(last(c, "assets", "ok")?["attempt"], 400);
        assert_eq!(last(c, "assets", "offline")?["failures"], 1);
        assert_eq!(events::cached_metrics(c, "ok")?, events::metrics(c, "ok")?);
        Ok(())
    })?;
    checked(&d, &key, true, &r, None, |c| {
        events::detect(c, "ok", 500, "integrity", "CRITICAL", "new", "test")
    })?;
    checked(&d, &key, false, &r, None, |c| {
        assert_eq!(events::cached_metrics(c, "ok")?, events::metrics(c, "ok")?);
        Ok(())
    })
}

#[test]
fn revoked_while_offline_then_reauthorized() -> R {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?.join("store");
    private(&dir)?;
    let registry = TestRegistry::default();
    let key = [42; 32];
    let enabled = Policy {
        enabled: true,
        ..Policy::default()
    };
    let a = "intermittent";
    let stale = checked(&dir, &key, true, &registry, None, |c| {
        put(c, "monitoring_settings", a, "current", 1, &json!(enabled))?;
        let plan = cycle::Plan::read(c, a, false)?;
        agent::publish_one(
            c,
            cycle::Reading {
                plan,
                at: 400,
                sample: None,
                failure: Some("indisponible"),
            },
        )?;
        cycle::Plan::read(c, a, false)
    })?;
    checked(&dir, &key, true, &registry, None, |c| {
        put(
            c,
            "monitoring_settings",
            a,
            "current",
            401,
            &json!(Policy::default()),
        )?;
        let rejected = agent::publish_one(
            c,
            cycle::Reading {
                plan: stale,
                at: 1600,
                sample: Some(collect::Sample::default()),
                failure: None,
            },
        );
        assert_eq!(Issue::from_error(&rejected.unwrap_err()), Issue::Stale);
        assert_eq!(last(c, "assets", a)?["attempt"], 400);
        put(
            c,
            "monitoring_settings",
            a,
            "current",
            1800,
            &json!(enabled),
        )?;
        let plan = cycle::Plan::read(c, a, false)?;
        agent::publish_one(
            c,
            cycle::Reading {
                plan,
                at: 2400,
                sample: Some(collect::Sample::default()),
                failure: None,
            },
        )?;
        Ok(())
    })?;
    checked(&dir, &key, false, &registry, None, |c| {
        assert_eq!(last(c, "assets", a)?["attempt"], 2400);
        assert!(last(c, "assets", "other")?.is_null());
        Ok(())
    })
}

// Replay the two transaction shapes with identical sealed fixtures. No OS services.
#[test]
fn publication_cost() -> R {
    for grouped in [false, true] {
        let tmp = tempfile::tempdir()?;
        let d = tmp.path().canonicalize()?.join("bench");
        private(&d)?;
        let r = TestRegistry::default();
        let key = [8; 32];
        let ids = ["a", "b", "c", "d"];
        let p = Policy {
            enabled: true,
            ..Policy::default()
        };
        checked(&d, &key, true, &r, None, |c| {
            for a in ids {
                put(c, "monitoring_settings", a, "current", 1, &json!(p))?;
                for t in 0..96 {
                    put(
                        c,
                        "observations",
                        a,
                        &format!("{t:032x}"),
                        t,
                        &json!({"at":t,"raw":{"cpu":25,"ram":40,"disk":75},"context":"normal"}),
                    )?;
                }
            }
            Ok(())
        })?;
        let mut calls = 0;
        let mut writes = 0;
        let mut volume = 0;
        let mut longest = 0.;
        let mut locked = 0.;
        let start = Instant::now();
        macro_rules! access {
            ($write:expr,$op:expr) => {{
                let _held = session(&d)?;
                let t = Instant::now();
                let result = checked(&d, &key, $write, &r, None, $op)?;
                let ms = t.elapsed().as_secs_f64() * 1000.;
                locked += ms;
                longest = f64::max(ms, longest);
                calls += 1;
                if $write {
                    writes += 1;
                    volume += d.join("memory.sealed").metadata()?.len();
                }
                result
            }};
        }
        let plans = access!(false, |c| ids
            .iter()
            .map(|a| cycle::Plan::read(c, a, false))
            .collect::<R<Vec<_>>>());
        let link = |c: &Connection| {
            put(
                c,
                "assets",
                "mac",
                "current",
                100,
                &json!({"state":"fixture"}),
            )
        };
        let record = |c: &Connection, plan| {
            let mut sample = collect::Sample::default();
            sample.metrics.extend([
                ("cpu".into(), 24.),
                ("ram".into(), 36.),
                ("disk".into(), 63.),
            ]);
            agent::publish_one(
                c,
                cycle::Reading {
                    plan,
                    sample: Some(sample),
                    at: 100,
                    failure: None,
                },
            )
            .map(|_| ())
        };
        if grouped {
            access!(true, |c| {
                link(c)?;
                for plan in plans {
                    record(c, plan)?;
                }
                Ok(())
            });
        } else {
            access!(true, link);
            for plan in plans {
                access!(false, |c| Policy::load(c, &plan.asset));
                access!(true, |c| record(c, plan));
            }
        }
        assert_eq!(
            r.load()?.unwrap().current.unwrap().stamp.sequence,
            1 + writes
        );
        println!(
            "IO {calls} {writes} {volume} {locked:.2} {longest:.2} {:.2}",
            start.elapsed().as_secs_f64() * 1000.
        );
    }
    Ok(())
}

#[test]
fn aggregate_windows() -> R {
    let c = connection(None)?;
    for i in 0..1025 {
        let id = i.to_string();
        put(
            &c,
            "incidents",
            "test",
            &id,
            i,
            &json!({"status":"resolved","opened":i,"closed":i+7}),
        )?;
        put(
            &c,
            "user_decisions",
            "test",
            &id,
            i,
            &json!({"rule":"demo","decision":"watch"}),
        )?;
        put(&c, "deliveries", "test", &id, i, &json!({"sent":i%2==0}))?;
    }
    assert_eq!(
        events::metrics(&c, "test")?,
        json!({"states":{"resolved":1024},"rules":{"demo":{"watch":1024}},"notifications":256,"mean_seconds":7,"events":0})
    );
    assert_eq!(events::metrics(&c, "other")?["states"], json!({}));
    Ok(())
}
