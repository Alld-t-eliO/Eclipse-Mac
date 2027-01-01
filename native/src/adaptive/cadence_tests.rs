use super::*;
#[test]
fn deadlines_and_old_images() {
    let mut p = Policy {
        enabled: true,
        ..Default::default()
    };
    let mut v = json!({"attempt":10002});
    assert_eq!(deadline(&v, &p, 10900).earliest, 10902);
    let first = Deadline {
        nominal: 10000,
        earliest: 10000,
    };
    stamp(&mut v, &p, first, 10000, 10002);
    assert_eq!(deadline(&v, &p, 10900).earliest, 10900);
    assert!(!due(&v, &p, 10899));
    v["failures"] = json!(2);
    assert_eq!(deadline(&v, &p, 10900).earliest, 13602);
    p.interval = 30;
    assert_eq!(deadline(&v, &p, 10900).earliest, 17202);
    p.enabled = false;
    assert!(!eligible(&v, &p, 50000));
}

fn stats(mut v: Vec<i64>) -> String {
    v.sort_unstable();
    let n = v.len();
    assert!(n > 0);
    format!(
        "{:.1}/{}/{}/{}",
        v.iter().sum::<i64>() as f64 / n as f64,
        v[n / 2],
        v[(n * 95).div_ceil(100) - 1],
        v[n - 1]
    )
}

#[test]
fn cadence_matrix() {
    for mode in [
        "normal", "latency", "ssh", "network", "sleep", "load", "change", "mixed",
    ] {
        for n in [1, 5, 10, 25, 50] {
            let mut state = vec![Value::Null; n];
            let mut tries = Vec::new();
            let mut oks = Vec::new();
            let mut delays = Vec::new();
            let mut counts = vec![0; n];
            let mut failures = 0;
            let mut p = Policy {
                enabled: true,
                deep: 60,
                ..Default::default()
            };
            for tick in 0..288 {
                if (mode == "sleep" && (80..92).contains(&tick))
                    || (mode == "mixed" && (80..85).contains(&tick))
                {
                    continue;
                }
                if mode == "change" {
                    p.interval = if (96..192).contains(&tick) { 30 } else { 15 };
                }
                let now = 100000 + tick * 300;
                let mut pending = Vec::new();
                for (i, v) in state.iter_mut().enumerate() {
                    if !eligible(v, &p, now) {
                        continue;
                    }
                    if mode == "network" && (80..92).contains(&tick) {
                        if due(v, &p, now) {
                            v["network_deferred"] = json!(now);
                        }
                        continue;
                    }
                    pending.push((i, deadline(v, &p, now), now - num(v, "deep") >= p.deep * 60));
                }
                pending.sort_by_key(|x| (x.1.earliest, num(&state[x.0], "attempt")));
                let mut queue = std::collections::VecDeque::from(pending);
                let mut start = now;
                let mut left = LIMIT_PER_TICK;
                while let Some((a, b)) = next_wave(&mut queue, left, |x| x.2) {
                    assert!(!a.2 || !b.is_some_and(|x| x.2));
                    start = start.max(a.1.earliest).max(b.map_or(0, |x| x.1.earliest));
                    if start >= now + WINDOW as i64 {
                        break;
                    }
                    let mut finish = start;
                    for (i, d, deep) in [Some(a), b].into_iter().flatten() {
                        let v = &mut state[i];
                        let before = num(v, "started");
                        if before != 0 {
                            assert!(start - before >= p.interval * 60);
                            tries.push(start - before);
                        }
                        let slow = (tick + i as i64) % 17 == 0;
                        let fail = slow && matches!(mode, "ssh" | "mixed");
                        let cost = match mode {
                            "load" => {
                                if deep {
                                    36
                                } else {
                                    19
                                }
                            }
                            "latency" => 2 + (tick + i as i64 * 5) % 9,
                            _ if fail => 25,
                            _ if deep => 8,
                            _ => 2,
                        };
                        let end = start + cost;
                        finish = finish.max(end);
                        if fail {
                            failures += 1;
                            v["failures"] = json!(num(v, "failures") + 1);
                        } else {
                            let last = num(v, "last");
                            if last > 0 {
                                oks.push(end - last);
                            }
                            v["last"] = json!(end);
                            v["failures"] = json!(0);
                            if deep {
                                v["deep"] = json!(end);
                            }
                        }
                        v["attempt"] = json!(end);
                        stamp(v, &p, d, start, end);
                        delays.push(num(v, "late_seconds"));
                        counts[i] += 1;
                        left -= 1;
                    }
                    start = finish;
                }
            }
            assert!(*counts.iter().min().unwrap() > 10);
            if mode == "normal" && n == 1 {
                assert!(tries.iter().all(|t| *t == 900));
            }
            println!(
                "cadence {mode} {n} {} {} {} {failures} {}-{}",
                stats(tries),
                stats(oks),
                stats(delays),
                counts.iter().min().unwrap(),
                counts.iter().max().unwrap()
            );
        }
    }
}
