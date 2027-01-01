use super::budget::*;
use super::*;
use rusqlite::Connection;

fn seed(c: &Connection, n: i64) -> R {
    for a in ["a", "b"] {
        put(c, "assets", a, "current", 1, &json!({"state":"available"}))?;
        for i in 0..n {
            put(
                c,
                "observations",
                a,
                &i.to_string(),
                i,
                &json!({"at":i,"raw":{"cpu":if i==3 {99}else{20},"ram":40,"disk":75}}),
            )?;
        }
    }
    Ok(())
}

#[test]
fn shared_limits_and_policy_changes() -> R {
    let c = store::connection(None)?;
    seed(&c, 512)?;
    let mut p = Policy {
        capacity: 256,
        ..Policy::default()
    };
    rotate(&c, "a", &p, 512)?;
    assert_eq!(rows(&c, "observations", "a", 600)?.len(), 256);
    p.capacity = 4096;
    rotate(&c, "a", &p, 512)?;
    assert_eq!(rows(&c, "observations", "a", 600)?.len(), 256);
    assert_eq!(rows(&c, "observations", "b", 600)?.len(), 512);
    for i in 2..50 {
        put(
            &c,
            "monitoring_settings",
            &format!("m{i}"),
            "current",
            1,
            &json!(p),
        )?;
    }
    let info = status(&c, "b", &p)?;
    assert_eq!(info["machines"], 50);
    assert_eq!(info["effective"], 409);
    let recent = rows(&c, "observations", "b", 96)?;
    rotate(&c, "b", &p, 512)?;
    let values = rows(&c, "observations", "b", 600)?;
    assert!(values.len() <= 409 && values.iter().any(|v| v["raw"]["cpu"] == 99));
    assert_eq!(&values[..96], recent);
    for days in [7, 30, 90] {
        let policy = Policy {
            window: days,
            retention: days,
            ..p.clone()
        };
        let observed = status(&c, "b", &policy)?;
        assert_eq!(num(&observed, "raw"), values.len() as i64);
        assert_eq!(num(&observed, "thinned"), 512 - values.len() as i64);
        assert_eq!(observed["window_limited"], true);
        assert_eq!(num(&observed, "used") + num(&observed, "remaining"), CAP);
    }
    p.retention = 7;
    rotate(&c, "b", &p, 8 * 86400)?;
    assert!(rows(&c, "observations", "b", 1)?.is_empty());
    for i in 50..220 {
        put(&c, "assets", &format!("m{i}"), "current", 1, &json!({}))?;
    }
    p.enabled = true;
    assert!(validate(&c, "a", &p).is_err());
    p.enabled = false;
    validate(&c, "a", &p)
}

#[test]
fn pressure_is_atomic_and_leaves_security_and_learning_untouched() -> R {
    let mut c = store::connection(None)?;
    seed(&c, 300)?;
    let p = Policy::default();
    let tables = [
        "incidents",
        "user_decisions",
        "baseline_versions",
        "baselines",
        "exceptions",
        "behavior_profiles",
        "profile_history",
    ];
    let saved = json!({"id":"fixture","anchors":{"normal":{"cpu":20}},"samples":[],"expires":2_000_000,"revoked":false});
    for t in tables {
        put(&c, t, "a", "fixture", 0, &saved)?;
    }
    let recent = rows(&c, "observations", "a", 96)?;
    let before = rows(&c, "observations", "a", 300)?;
    {
        let tx = sql(c.transaction())?;
        headroom(&tx, 28 * 1024 * 1024, false)?;
        assert_eq!(rows(&tx, "observations", "a", 300)?, recent);
        // simulate an interrupted rotation by dropping the uncommitted transaction
    }
    assert_eq!(rows(&c, "observations", "a", 300)?, before);
    let tx = sql(c.transaction())?;
    headroom(&tx, 28 * 1024 * 1024, false)?;
    prune(&tx, "a", &p, 900_000)?;
    sql(tx.commit())?;
    for t in tables {
        assert_eq!(last(&c, t, "a")?, saved);
    }
    assert_eq!(rows(&c, "observations", "a", 300)?, recent);
    assert_eq!(rows(&c, "observations", "b", 300)?.len(), 96);
    Ok(())
}

#[test]
fn actual_page_pressure_preserves_recent_and_reuses_space() -> R {
    let mut c = store::connection(None)?;
    let tx = sql(c.transaction())?;
    sql(tx.execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<3600)
 INSERT INTO observations SELECT 'a',printf('%d',i),i,json_object('at',i,'pad',printf('%07600d',1)) FROM n;"))?;
    let before = status(&tx, "a", &Policy::default())?;
    assert_eq!(before["pressure"], true);
    let recent = rows(&tx, "observations", "a", 96)?;
    headroom(&tx, 0, true)?;
    let after = status(&tx, "a", &Policy::default())?;
    assert!(num(&after, "used") < num(&before, "used"));
    assert_eq!(rows(&tx, "observations", "a", 96)?, recent);
    put(&tx, "observations", "a", "new", 3601, &json!({"at":3601}))?;
    assert_eq!(last(&tx, "observations", "a")?["at"], 3601);
    assert_eq!(
        status(&tx, "a", &Policy::default())?["image"],
        before["image"]
    );
    sql(tx.commit())
}

#[test]
fn storage_failures_are_distinct() {
    for (errno, issue) in [
        (libc::ENOSPC, store::Issue::Disk),
        (libc::EDQUOT, store::Issue::Disk),
        (libc::EINTR, store::Issue::Interrupted),
    ] {
        assert_eq!(
            store::Issue::from_error(&std::io::Error::from_raw_os_error(errno)),
            issue
        );
    }
    for (code, issue) in [
        (rusqlite::ffi::SQLITE_FULL, store::Issue::Capacity),
        (rusqlite::ffi::SQLITE_CORRUPT, store::Issue::Corrupt),
        (rusqlite::ffi::SQLITE_INTERRUPT, store::Issue::Interrupted),
    ] {
        let e = sql::<()>(Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        )))
        .unwrap_err();
        assert_eq!(store::Issue::from_error(&e), issue);
    }
}

#[test]
fn retention_cutoffs_keep_active_evidence_and_other_assets() -> R {
    for days in [1, 7, 30, 90] {
        let c = store::connection(None)?;
        let p = Policy {
            window: days,
            retention: days,
            ..Policy::default()
        };
        let cutoff = 100_000;
        for asset in ["a", "b"] {
            for at in [cutoff - 1, cutoff, cutoff + 1] {
                put(
                    &c,
                    "observations",
                    asset,
                    &at.to_string(),
                    at,
                    &json!({"at":at}),
                )?;
            }
        }
        let evidence = json!({"status":"active","id":"fixture"});
        for table in [
            "incidents",
            "user_decisions",
            "baselines",
            "behavior_profiles",
        ] {
            put(&c, table, "a", "fixture", cutoff - 1, &evidence)?;
        }
        prune(&c, "a", &p, cutoff + days * 86_400)?;
        let remaining = rows(&c, "observations", "a", 3)?;
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|v| num(v, "at") >= cutoff));
        assert_eq!(rows(&c, "observations", "b", 3)?.len(), 3);
        for table in [
            "incidents",
            "user_decisions",
            "baselines",
            "behavior_profiles",
        ] {
            assert_eq!(last(&c, table, "a")?, evidence);
        }
    }
    Ok(())
}
