use super::*;
pub fn select(c: &Connection, a: &str, action: &str, id: &str, keys: &[String], at: i64) -> R {
    let prev = last(c, "baselines", a)?;
    let source = match action {
        "approve" => {
            let v = last(c, "inventory", a)?;
            require(
                v["id"] == id && (0..=1800).contains(&(at - num(&v, "at"))),
                "Réexamen requis",
            )?;
            v
        }
        "restore" => rows(c, "baseline_versions", a, 128)?
            .into_iter()
            .find(|v| v["id"] == id)
            .ok_or_else(|| err("Version absente"))?,
        "revoke" => {
            require(prev["id"] == id, "Version modifiée")?;
            prev.clone()
        }
        _ => return Err(err("Action inconnue")),
    };
    let mut hashes = if action == "restore" {
        source["hashes"].clone()
    } else {
        prev.get("hashes").cloned().unwrap_or(json!({}))
    };
    if action != "restore" {
        require(!keys.is_empty(), "Aucune catégorie sélectionnée")?;
        for k in keys {
            require(
                source["hashes"][k].is_string(),
                "Élément incomplet ou absent",
            )?;
            if action == "approve" {
                hashes[k] = source["hashes"][k].clone()
            } else {
                hashes
                    .as_object_mut()
                    .ok_or_else(|| err("Référence invalide"))?
                    .remove(k);
            }
        }
    }
    let version = json!({"id":random_id()?,"at":at,"action":action,"source":id,"parent":prev["id"],"hashes":hashes,"version":num(&prev,"version")+1});
    put(
        c,
        "baseline_versions",
        a,
        text(&version["id"]),
        at,
        &version,
    )?;
    put(c, "baselines", a, "current", at, &version)
}
pub fn observe(
    c: &Connection,
    a: &str,
    mut s: collect::Sample,
    deep: bool,
    at: i64,
    p: &Policy,
) -> R<Value> {
    let baseline = last(c, "baselines", a)?;
    let mut info = last(c, "assets", a)?;
    s.metrics.retain(|k, v| {
        let valid = v.is_finite()
            && *v >= 0.
            && (!matches!(k.as_str(), "disk" | "cpu" | "ram") || *v <= 100.);
        if !valid {
            s.missing.insert(k.clone());
        }
        valid && !s.missing.contains(k)
    });
    let hashes = s.hashes();
    let mut trusted = info["trusted"] == true
        && info["base"] == baseline["id"]
        && (0..=p.deep * 60).contains(&(at - num(&info, "deep")));
    let mut review = Value::Null;
    if deep {
        let mut status = json!({});
        let ssh = correlation::ssh_sources(&s);
        let mut known = 0;
        trusted = true;
        let empty = serde_json::Map::new();
        let prior = baseline["hashes"].as_object().unwrap_or(&empty);
        let keys = prior
            .keys()
            .chain(hashes.as_object().unwrap().keys())
            .chain(s.missing.iter())
            .collect::<std::collections::BTreeSet<_>>();
        for k in keys {
            let (level, reason) = if hashes[k].is_null() {
                ("UNKNOWN", "Mesure absente ou partielle")
            } else if s.critical.contains(k) {
                ("CRITICAL", "Protection désactivée selon la sonde")
            } else if !prior.contains_key(k) {
                ("UNKNOWN", "Aucune validation pour cette catégorie")
            } else if hashes[k] != prior[k] {
                (
                    if matches!(
                        k.as_str(),
                        "integrity"
                            | "persistence"
                            | "ssh"
                            | "firewall"
                            | "sip"
                            | "filevault"
                            | "gatekeeper"
                    ) {
                        "SUSPICIOUS"
                    } else {
                        "REVIEW"
                    },
                    "Empreinte différente de la référence validée",
                )
            } else {
                known += 1;
                ("NORMAL", "Empreinte identique")
            };
            if prior.contains_key(k)
                || level == "CRITICAL"
                || (!prior.is_empty()
                    && matches!(
                        k.as_str(),
                        "integrity"
                            | "persistence"
                            | "sip"
                            | "filevault"
                            | "firewall"
                            | "gatekeeper"
                    )
                    && hashes[k].is_string())
            {
                if level != "NORMAL" {
                    trusted = false;
                }
                events::observe(
                    c,
                    a,
                    at,
                    k,
                    level,
                    (&format!("{}", hashes[k]), reason),
                    events::Evidence {
                        context: None,
                        candidate: false,
                        band: None,
                        saturated: false,
                        reliable: a == "mac",
                        complete: hashes[k].is_string(),
                        fresh: true,
                        compared: prior.contains_key(k),
                        consistent: !s.missing.contains(k),
                        corroborated: k == "ssh" && ssh,
                    },
                )?;
            }
            status[k] = json!(level);
        }
        if ssh {
            correlation::component(c, a, at)?;
        }
        trusted &= known > 0
            && !prior.is_empty()
            && s.critical.is_empty()
            && prior.contains_key("integrity")
            && ["sip", "filevault", "gatekeeper", "firewall"]
                .iter()
                .all(|k| !s.missing.contains(*k));
        review =
            json!({"id":random_id()?,"at":at,"hashes":hashes,"status":status,"missing":s.missing});
        put(c, "inventory", a, "pending", at, &review)?;
        info["deep"] = json!(at);
        info["base"] = baseline["id"].clone();
    }
    let changes = learning::analyze(c, a, p, &mut s, at, trusted)?;
    let complete = ["cpu", "ram", "disk"]
        .iter()
        .all(|k| s.metrics.contains_key(*k));
    for k in s.metrics.keys() {
        if let Some(change) = changes.get(k) {
            events::observe(
                c,
                a,
                at,
                k,
                change.impact,
                (&format!("load:{k}:{}", change.direction), &change.reason),
                events::Evidence {
                    context: Some(&s.context),
                    candidate: change.candidate,
                    band: match k.as_str() {
                        "cpu" | "ram" | "disk" => Some(
                            ((if change.direction == "low" {
                                100. - s.metrics[k]
                            } else {
                                s.metrics[k]
                            }) / 5.)
                                .floor() as i64,
                        ),
                        "backup_failures" | "failed_services" => Some(s.metrics[k] as i64),
                        _ => None,
                    },
                    saturated: k == "disk" && s.metrics[k] >= p.limit(k) as f64,
                    reliable: a == "mac",
                    complete,
                    fresh: true,
                    consistent: complete,
                    ..Default::default()
                },
            )?;
        } else {
            events::detect(c, a, at, k, "NORMAL", "", "")?
        }
    }
    events::detect(
        c,
        a,
        at,
        "availability",
        if complete { "NORMAL" } else { "UNKNOWN" },
        "partial",
        "Mesures incomplètes",
    )?;
    correlation::evaluate(c, a, at, p, &s.context)?;
    info["trusted"] = json!(trusted);
    info["last"] = json!(at);
    info["attempt"] = json!(at);
    info["failures"] = json!(0);
    info["state"] = json!(if complete { "available" } else { "partial" });
    put(c, "assets", a, "current", at, &info)?;
    Ok(review)
}
pub fn failure(c: &Connection, a: &str, at: i64, why: &str) -> R {
    let mut v = last(c, "assets", a)?;
    v["attempt"] = json!(at);
    v["trusted"] = json!(false);
    v["state"] = json!(why);
    v["failures"] = json!(num(&v, "failures") + 1);
    put(c, "assets", a, "current", at, &v)?;
    events::detect(c, a, at, "availability", "UNKNOWN", why, why)
}
