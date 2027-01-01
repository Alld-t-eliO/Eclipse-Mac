use super::*;
use std::collections::BTreeMap;
fn median(mut v: Vec<f64>) -> f64 {
    let n = v.len();
    let (left, upper, _) = v.select_nth_unstable_by(n / 2, f64::total_cmp);
    if n % 2 == 1 {
        *upper
    } else {
        (left.iter().copied().max_by(f64::total_cmp).unwrap() + *upper) / 2.
    }
}
fn robust(v: &[f64]) -> Option<(f64, f64)> {
    if v.len() < 12 {
        return None;
    }
    let m = median(v.to_vec());
    let mad = median(v.iter().map(|n| (n - m).abs()).collect());
    Some((m, (6. * 1.4826 * mad).max(12.)))
}
pub struct Change {
    pub impact: &'static str,
    pub candidate: bool,
    pub reason: String,
    pub direction: &'static str,
}
pub fn analyze(
    c: &Connection,
    a: &str,
    p: &Policy,
    s: &mut collect::Sample,
    at: i64,
    trust: bool,
) -> R<BTreeMap<String, Change>> {
    let mut profile = last(c, "behavior_profiles", a)?;
    let old = last(c, "observations", a)?;
    let gap = at - num(&old, "at");
    for name in ["rx", "tx", "disk_MB"] {
        if let (Some(v), Some(b)) = (s.metrics.get(name).copied(), old["raw"][name].as_f64()) {
            if gap > 0 && gap <= p.interval * 180 && v >= b {
                s.metrics.insert(
                    format!("{name}_KiBs"),
                    (v - b) / gap as f64 * if name == "disk_MB" { 1024. } else { 1. / 1024. },
                );
            }
        }
    }
    let cpu = s.metrics.get("cpu").copied().unwrap_or_default();
    let context = if p.maintenance > at {
        "maintenance"
    } else if !s.context.is_empty() {
        &s.context
    } else if !s.metrics.contains_key("cpu") {
        "indéterminé"
    } else if cpu < 10. {
        "repos"
    } else if cpu >= 75. {
        "intensif"
    } else {
        "normal"
    };
    let context = context.to_string();
    s.context = context.clone();
    let context = context.as_str();
    let mut changes = BTreeMap::new();
    let mut stats = json!({});
    let mut samples = match profile.get_mut("samples").map(Value::take) {
        Some(Value::Array(rows)) => rows,
        None | Some(Value::Null) => Vec::new(),
        _ => return Err(err("Profil statistique invalide")),
    };
    samples.retain(|v| num(v, "at") >= at - p.window * 86400 && num(v, "at") <= at);
    let learned = history(&samples, context);
    let concern = correlation::concerning(c, a)? || !s.critical.is_empty();
    let eligible = trust && !concern && p.learning && p.maintenance <= at && gap >= 60;
    let complete = ["cpu", "ram", "disk"]
        .iter()
        .all(|k| s.metrics.contains_key(*k));
    let backup_warning = match s.metrics.get("backup_failures") {
        Some(n) => *n > 0.,
        None => events::active(c, a, "backup_failures")?.is_some_and(|i| {
            num(&i, "clear") == 0
                && (0..=p.correlation_minutes * 60).contains(&(at - num(&i, "seen")))
        }),
    };
    let safe = eligible
        && complete
        && s.metrics.get("failed_services").is_none_or(|n| *n <= 0.)
        && !backup_warning;
    let mut accepted = BTreeMap::new();
    let mut admission = json!({});
    for k in ["cpu", "ram", "disk"] {
        if !s.metrics.contains_key(k) {
            admission[k] = json!("absente ou invalide");
        }
    }
    for (k, v) in &s.metrics {
        if matches!(k.as_str(), "rx" | "tx" | "disk_MB") {
            continue;
        }
        let values = learned.get(k).map(Vec::as_slice).unwrap_or_default();
        let mut anomaly = matches!(k.as_str(), "cpu" | "ram" | "disk") && *v >= p.limit(k) as f64
            || matches!(k.as_str(), "failed_services" | "backup_failures") && *v > 0.;
        let mut direction = "high";
        let mut reason = format!("{v:.1} · seuil {} %", p.limit(k));
        if k == "backup_failures" {
            reason = format!("{v:.0} échec(s) de copie dans la fenêtre");
        }
        if k == "failed_services" {
            reason = format!("{v:.0} service(s) en échec")
        }
        let hard = anomaly;
        let scope = if k == "disk" { "volume" } else { context };
        let center = robust(values);
        // Keep the accepted guardrail when old samples expire or are thinned.
        let prior = profile["anchors"][scope][k]
            .as_f64()
            .or_else(|| profile["anchors"][context][k].as_f64());
        let anchor = prior.or_else(|| center.map(|v| v.0));
        let width = profile["widths"][scope][k]
            .as_f64()
            .or_else(|| center.map(|v| v.1))
            .unwrap_or(12.);
        let mut delta = 0.;
        if let Some(anchor) = anchor {
            let (m, d) = center.unwrap_or((anchor, width));
            if eligible {
                profile["anchors"][scope][k] = json!(anchor);
                profile["widths"][scope][k] = json!(width);
            }
            stats[k] = json!({"count":values.len(),"anchor":anchor});
            if center.is_some() {
                stats[k]["median"] = json!(m);
                stats[k]["distance"] = json!(d);
            }
            if (v - m).abs() > d || (v - anchor).abs() > width {
                let base = if (v - anchor).abs() > width {
                    anchor
                } else {
                    m
                };
                delta = *v - base;
                if !hard {
                    if delta < 0. {
                        direction = "low";
                    }
                    reason = format!("{v:.1} · repère {base:.1} · écart {delta:+.1}");
                }
                anomaly = true;
            }
        } else {
            stats[k] = json!({"count":values.len()})
        }
        if anomaly {
            let mut impact = "REVIEW";
            let mut candidate = !hard && safe && recalibration::supported(k);
            if k == "disk" && direction == "low" {
                let active = events::active(c, a, k)?;
                let prior = active.as_ref().filter(|i| {
                    i["fingerprint"] == state::digest(format!("{a}:disk:load:disk:low").as_bytes())
                });
                let count = prior.map_or(0, |i| num(i, "count"));
                let adverse = concern
                    || backup_warning
                    || prior
                        .is_some_and(|i| matches!(text(&i["level"]), "CRITICAL" | "SUSPICIOUS"));
                let message = if adverse {
                    impact = "SUSPICIOUS";
                    candidate = false;
                    "Baisse avec indices de sécurité ou échec de sauvegarde · vérifier les données"
                } else if delta <= -30. {
                    "Forte baisse inexpliquée · vérifier une éventuelle suppression"
                } else if p.maintenance > at {
                    "Baisse pendant la maintenance · cause à confirmer"
                } else if trust
                    && complete
                    && count < 3
                    && prior.is_none_or(|i| i["level"] == "INFORMATION")
                {
                    impact = "INFORMATION";
                    "Espace libéré · vérifier un nettoyage, une rotation ou une désinstallation"
                } else {
                    "Baisse inexpliquée · vérifier les opérations et les sauvegardes"
                };
                reason = format!("{message} · {reason}");
            } else if k == "disk" {
                let label = if hard {
                    "Saturation du stockage"
                } else if context == "sauvegarde" {
                    "Hausse pendant une sauvegarde · vérifier le volume"
                } else {
                    "Hausse inhabituelle du stockage"
                };
                reason = format!("{label} · {reason}");
            } else if direction == "low" && recalibration::supported(k) {
                if safe && !matches!(k.as_str(), "rx_KiBs" | "tx_KiBs" | "disk_MB_KiBs") {
                    impact = "INFORMATION";
                }
                reason = format!(
                    "Baisse de charge · contrôler le retour à l’activité habituelle · {reason}"
                );
            } else if context == "compilation" || context == "sauvegarde" {
                reason = format!("{context} observée · {reason}");
            }
            admission[k] = json!("anomalie");
            changes.insert(
                k.clone(),
                Change {
                    reason,
                    direction,
                    impact,
                    candidate,
                },
            );
        } else if eligible {
            // Include this admission in the displayed count. Establish the initial
            // guardrail immediately, even if the next scan is outside the window.
            stats[k]["count"] = json!(values.len() + 1);
            if values.len() == 11 {
                let mut initial = values.to_vec();
                initial.push(*v);
                if let Some((m, d)) = robust(&initial) {
                    if prior.is_none() {
                        profile["anchors"][scope][k] = json!(m);
                        profile["widths"][scope][k] = json!(d);
                        stats[k]["anchor"] = json!(m);
                    }
                    stats[k]["median"] = json!(m);
                    stats[k]["distance"] = json!(d);
                }
            }
            accepted.insert(k.clone(), *v);
            admission[k] = json!("apprise");
        } else {
            admission[k] = json!(if !trust || concern {
                "confiance insuffisante"
            } else if !p.learning {
                "désactivée"
            } else if p.maintenance > at {
                "maintenance"
            } else {
                "intervalle insuffisant"
            });
        }
    }
    let learned_any = !accepted.is_empty();
    if learned_any {
        samples.push(json!({"at":at,"context":context,"values":accepted}));
        // Preserve the time span, thinning dense runs first.
        while samples.len() > 512 {
            let i = (1..samples.len() - 1)
                .min_by_key(|i| num(&samples[i + 1], "at") - num(&samples[i - 1], "at"))
                .unwrap();
            let removed = samples.remove(i);
            if let Some(metrics) = removed["values"].as_object() {
                for k in metrics.keys() {
                    if (k == "disk" || removed["context"] == context)
                        && stats[k]["count"].is_number()
                    {
                        stats[k]["count"] = json!(num(&stats[k], "count").saturating_sub(1));
                    }
                }
            }
        }
    }
    if p.learning {
        profile["samples"] = Value::Array(samples);
        profile["stats"] = stats;
        profile["context"] = json!(context);
        put(c, "behavior_profiles", a, "live", at, &profile)?;
    }
    put(
        c,
        "observations",
        a,
        &random_id()?,
        at,
        &json!({"at":at,"raw":s.metrics,"context":context,"learned":learned_any,"admission":admission,"eligible":safe,"base":last(c,"baselines",a)?["id"]}),
    )?;
    Ok(changes)
}
pub fn change(c: &Connection, a: &str, restore: bool, at: i64) -> R {
    let current = last(c, "behavior_profiles", a)?;
    let previous = last(c, "profile_history", a)?;
    require(!restore || !previous.is_null(), "Aucun profil à restaurer")?;
    if !current.is_null() {
        put(c, "profile_history", a, "previous", at, &current)?;
    }
    put(
        c,
        "behavior_profiles",
        a,
        "live",
        at,
        if restore { &previous } else { &Value::Null },
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn outlier() {
        assert!(robust(&[1.; 11]).is_none());
        let mut v = vec![15.; 30];
        v.extend([100., 98., 90.]);
        assert_eq!(robust(&v), Some((15., 12.)));
    }
}

fn history(samples: &[Value], context: &str) -> BTreeMap<String, Vec<f64>> {
    let mut learned = BTreeMap::<String, Vec<f64>>::new();
    for row in samples {
        if let Some(obj) = row["values"].as_object() {
            for (k, v) in obj {
                // Storage belongs to the volume, not to the CPU activity class.
                if k != "disk" && row["context"] != context {
                    continue;
                }
                if let Some(n) = v.as_f64() {
                    learned.entry(k.clone()).or_default().push(n);
                }
            }
        }
    }

    learned
}
#[test]
fn median_matches_ordered_reference() {
    for n in 1..=512 {
        let mut v = (0..n).map(|i| ((i * 137) % 57) as f64).collect::<Vec<_>>();
        let m = median(v.clone());
        v.sort_by(f64::total_cmp);
        assert_eq!(m, (v[n / 2] + v[(n - 1) / 2]) / 2.);
    }
}
