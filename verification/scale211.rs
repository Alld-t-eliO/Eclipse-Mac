use super::*;
use std::time::Instant;

fn elapsed(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.
}
fn scalar(c: &Connection, statement: &str) -> R<i64> {
    sql(c.query_row(statement, [], |r| r.get(0)))
}

#[test]
fn scale211() -> R {
    let count: usize = std::env::var("FLEET").unwrap().parse().unwrap();
    let depth: usize = std::env::var("DEPTH").unwrap().parse().unwrap();
    assert!([1, 5, 10, 25, 50].contains(&count) && [96, 960, 4096].contains(&depth));
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?.join("test");
    private(&dir)?;
    let path = dir.join("memory.sealed");
    let r = TestRegistry::default();
    let key = [39; 32];
    let p = Policy {
        capacity: 4096,
        ..Policy::default()
    };
    let t = 1_800_000_000;
    let ids = (0..count).map(|i| format!("{i:064x}")).collect::<Vec<_>>();
    let mut out = json!({"machines":count,"depth":depth});
    let start = Instant::now();
    let seed = checked(&dir, &key, true, &r, None, |c| {
        for a in &ids {
            put(c, "monitoring_settings", a, "current", t, &json!(p))?;
            put(
                c,
                "assets",
                a,
                "current",
                t,
                &json!({"state":"available","attempt":t,"last":t}),
            )?;
            put(
                c,
                "baselines",
                a,
                "current",
                t,
                &json!({"id":"b".repeat(32),"hashes":{"integrity":"a".repeat(64)}}),
            )?;
            let samples=(0..depth.min(512)).map(|n|json!({"at":t-n as i64*900,"context":"normal","values":{"cpu":25,"ram":34,"disk":63}})).collect::<Vec<_>>();
            put(
                c,
                "behavior_profiles",
                a,
                "live",
                t,
                &json!({"samples":samples,"anchors":{"normal":{"ram":34}}}),
            )?;
            for n in 0..8 {
                let rule = format!("fixture_{n}");
                events::detect(c, a, t - 2, &rule, "REVIEW", "fixture", "synthetic")?;
                let i = events::active(c, a, &rule)?.unwrap();
                events::decide(c, a, text(&i["id"]), "watch", "synthetic", 0, t - 1)?;
            }
        }
        let mut v = json!({"at":t,"raw":{"cpu":20,"ram":34,"disk":63,"rx":1024000000,"tx":2048000000,"swap":1,"pressure":2,"disk_MB":102400,"rx_KiBs":20,"tx_KiBs":31},"admission":{"cpu":"apprise","ram":"apprise","disk":"apprise","rx_KiBs":"apprise","tx_KiBs":"apprise","swap":"apprise","pressure":"apprise"},"context":"normal","learned":true,"eligible":true,"base":"b".repeat(32)});
        for lo in (0..depth).step_by(96) {
            let hi = (lo + 96).min(depth);
            for a in &ids {
                for i in lo..hi {
                    let at = t - (depth - i) as i64 * 900;
                    v["at"] = json!(at);
                    v["raw"]["cpu"] = json!(18 + i % 16);
                    put(c, "observations", a, &format!("{i:032x}"), at, &v)?;
                }
                prune(c, a, &p, t)?;
            }
        }
        out["free"] = json!(scalar(c, "pragma freelist_count")?);
        out["retained"] = json!(scalar(c, "select count(*) from observations")?);
        for table in [
            "observations",
            "observations_time",
            "sqlite_autoindex_observations_1",
            "behavior_profiles",
        ] {
            if let Ok(bytes) = scalar(
                c,
                &format!("select sum(pgsize) from dbstat where name='{table}'"),
            ) {
                out[table] = json!(bytes);
            }
        }
        Ok(())
    });
    out["seed"] = json!(elapsed(start));
    if let Err(e) = seed {
        assert!(!path.exists() && r.load()?.is_none());
        out["failure"] = json!(e.to_string());
        println!("BENCH {out}");
        return Ok(());
    }
    let size = path.metadata()?.len();
    out["bytes"] = json!(size);
    let data = read(&path)?;
    let start = Instant::now();
    let clear = Zeroizing::new(crypt(&data, &key, false)?);
    out["decrypt"] = json!(elapsed(start));
    let start = Instant::now();
    drop(crypt(&clear, &key, true)?);
    out["encrypt"] = json!(elapsed(start));
    let start = Instant::now();
    let c = connection(Some(&clear))?;
    out["open"] = json!(elapsed(start));
    drop(clear);
    drop(data);
    let start = Instant::now();
    assert_eq!(
        sql(c.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0)))?,
        "ok"
    );
    out["verify"] = json!(elapsed(start));
    let start = Instant::now();
    for a in &ids {
        projection::posture(&c, a, projection::Audience::Desktop)?;
    }
    out["dashboard"] = json!(elapsed(start));
    let start = Instant::now();
    for a in &ids {
        let _ = rows(&c, "observations", a, 96)?;
    }
    out["history"] = json!(elapsed(start));
    drop(c);
    let start = Instant::now();
    let result = checked(&dir, &key, true, &r, None, |c| {
        let start = Instant::now();
        for a in &ids {
            let mut s = collect::Sample::default();
            s.metrics.extend([
                ("cpu".into(), 24.),
                ("ram".into(), 35.),
                ("disk".into(), 61.),
            ]);
            baseline::observe(c, a, s, false, t, &p)?;
            prune(c, a, &p, t)?;
        }
        out["insert"] = json!(elapsed(start));
        Ok(())
    });
    out["cycle"] = json!(elapsed(start));
    if let Err(e) = result {
        out["failure"] = json!(e.to_string());
    }
    out["write"] = json!(path.metadata()?.len());
    println!("BENCH {out}");
    Ok(())
}
