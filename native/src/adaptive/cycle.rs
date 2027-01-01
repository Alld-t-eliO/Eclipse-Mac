//! Split planning, external I/O and publication. A stale plan cannot grant access.
use super::*;
pub(super) struct Plan {
    pub asset: String,
    pub deep: bool,
    pub policy: Policy,
    pub attempt: i64,
    pub when: agent::Deadline,
    started: Option<i64>,
    revision: Vec<i64>,
}
fn revision(c: &Connection, a: &str) -> R<Vec<i64>> {
    [
        "assets",
        "baselines",
        "monitoring_settings",
        "behavior_profiles",
        "user_decisions",
    ]
    .into_iter()
    .map(|t| {
        sql(c.query_row(
            &format!("SELECT coalesce(max(rowid),0) FROM {t} WHERE asset=?1"),
            [a],
            |r| r.get(0),
        ))
    })
    .collect()
}
impl Plan {
    pub fn read(c: &Connection, a: &str, deep: bool) -> R<Self> {
        let policy = Policy::load(c, a)?;
        let v = last(c, "assets", a)?;
        Self::new(c, a, deep, policy, &v)
    }
    pub fn new(c: &Connection, a: &str, deep: bool, policy: Policy, v: &Value) -> R<Self> {
        Ok(Self {
            asset: a.into(),
            deep,
            when: agent::deadline(v, &policy, clock()),
            started: None,
            policy,
            attempt: num(v, "attempt"),
            revision: revision(c, a)?,
        })
    }
    pub fn probe(mut self) -> R<Reading> {
        let a = self.asset.as_str();
        let p = &self.policy;
        let deep = self.deep;
        let _guard = lock(&store::root().join(format!("probe-{}", state::digest(a.as_bytes()))))?;
        check_target(a)?;
        let start = clock();
        self.started = Some(start);
        let result = collect::take(a, deep).map(|mut sample| {
            if a == "mac"
                && sample
                    .metrics
                    .get("disk")
                    .is_some_and(|d| *d >= p.limit("disk") as f64 || deep)
            {
                if let Ok((_, entries)) =
                    audit::matching(64, |e| e.event == "snapshot" && e.success == Some(false))
                {
                    let count = entries
                        .iter()
                        .filter_map(|e| e.at.parse::<jiff::Timestamp>().ok())
                        .filter(|t| {
                            (0..=p.correlation_minutes * 60).contains(&(start - t.as_second()))
                        })
                        .count();
                    sample
                        .metrics
                        .insert("backup_failures".into(), count as f64);
                }
            }
            sample
        });
        let failure = match &result {
            Ok(_) => None,
            Err(e) => Some(match e.kind() {
                std::io::ErrorKind::PermissionDenied => "Droits insuffisants",
                _ if e.to_string().contains("77)") => "Compte distant refusé",
                _ if e.to_string().contains("255)") => {
                    "Connexion SSH ou authentification indisponible"
                }
                _ if e.to_string().contains("Délai") => "Délai de connexion dépassé",
                _ => "Sonde indisponible ou invalide",
            }),
        };

        Ok(Reading {
            plan: self,
            at: clock(),
            sample: result.ok(),
            failure,
        })
    }
}
pub(super) struct Reading {
    pub plan: Plan,
    pub at: i64,
    pub sample: Option<collect::Sample>,
    pub failure: Option<&'static str>,
}
impl Reading {
    pub fn publish(self, c: &Connection, owner: bool) -> R<(Value, Option<String>)> {
        let Self {
            plan,
            at,
            sample,
            failure,
        } = self;
        let a = plan.asset.as_str();
        let deep = plan.deep;
        let p = plan.policy;
        if let Some(start) = plan.started {
            if at < start || (!owner && start < plan.when.earliest) {
                return Err(store::Issue::Stale.error());
            }
        }
        if revision(c, a)? != plan.revision
            || Policy::load(c, a)? != p
            || (!owner && (!p.enabled || p.pause > at))
            || at < plan.attempt
        {
            return Err(store::Issue::Stale.error());
        }
        let mut view = Value::Null;
        if let Some(s) = sample {
            if owner {
                view = json!({"schema":1,"asset":a,"at":at,"facts":s.facts,"missing":s.missing,"metrics":s.metrics});
            }
            let r = baseline::observe(c, a, s, deep, at, &p)?;
            if owner {
                view["review"] = r;
            }
        } else {
            baseline::failure(c, a, at, failure.ok_or_else(|| err("Sonde sans résultat"))?)?;
        }
        if let Some(start) = plan.started {
            let mut info = last(c, "assets", a)?;
            let when = if owner {
                agent::Deadline {
                    nominal: start,
                    earliest: start,
                }
            } else {
                plan.when
            };
            agent::stamp(&mut info, &p, when, start, at);
            if let Some(fields) = info.as_object_mut() {
                fields.remove("network_deferred");
            }
            put(c, "assets", a, "current", at, &info)?;
        }
        prune(c, a, &p, at)?;

        let notify = policy::delivery(c, a, &p, at)?;
        events::refresh_metrics(c, a, at)?;
        Ok((view, notify))
    }
}
