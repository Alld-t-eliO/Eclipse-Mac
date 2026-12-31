use super::*;
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub learning: bool,
    pub interval: i64,
    pub deep: i64,
    pub window: i64,
    pub retention: i64,
    pub capacity: i64,
    pub threshold: i64,
    pub cpu_limit: Option<i64>,
    pub ram_limit: Option<i64>,
    pub disk_limit: Option<i64>,
    pub recap: bool,
    pub correlation_minutes: i64,
    pub pause: i64,
    pub maintenance: i64,
    pub idle: i64,
    pub mode: String,
    pub quiet_from: i64,
    pub quiet_to: i64,
    pub cooldown: i64,
    pub recovery: bool,
    pub categories: Vec<String>,
    pub levels: Vec<String>,
    pub confidence: Vec<String>,
    pub muted: i64,
    pub digest: i64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            learning: true,
            interval: 15,
            deep: 360,
            window: 7,
            retention: 90,
            capacity: 4096,
            threshold: 90,
            cpu_limit: None,
            ram_limit: None,
            disk_limit: None,
            recap: true,
            correlation_minutes: 30,
            pause: 0,
            maintenance: 0,
            idle: 180,
            mode: "silent".into(),
            quiet_from: 0,
            quiet_to: 0,
            cooldown: 60,
            recovery: false,
            categories: vec![],
            levels: vec![],
            confidence: vec![],
            muted: 0,
            digest: 0,
        }
    }
}
impl Policy {
    pub fn limit(&self, k: &str) -> i64 {
        match k {
            "cpu" => self.cpu_limit,
            "ram" => self.ram_limit,
            "disk" => self.disk_limit,
            _ => None,
        }
        .unwrap_or(self.threshold)
    }
    pub fn validate(&self) -> R {
        require(
            (5..=1440).contains(&self.interval)
                && (self.interval..=10080).contains(&self.deep)
                && matches!(self.window, 1 | 7 | 30 | 90)
                && (self.window..=365).contains(&self.retention)
                && (256..=4096).contains(&self.capacity)
                && (50..=100).contains(&self.threshold)
                && ["cpu", "ram", "disk"]
                    .iter()
                    .all(|k| (50..=100).contains(&self.limit(k)))
                && (1..=1440).contains(&self.correlation_minutes)
                && (30..=900).contains(&self.idle)
                && matches!(
                    self.mode.as_str(),
                    "silent" | "minimal" | "balanced" | "advanced" | "custom"
                )
                && (0..24).contains(&self.quiet_from)
                && (0..24).contains(&self.quiet_to)
                && (5..=10080).contains(&self.cooldown)
                && matches!(self.digest, 0 | 1 | 7)
                && self
                    .categories
                    .iter()
                    .chain(&self.levels)
                    .chain(&self.confidence)
                    .all(|s| {
                        s.len() <= 40 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    }),
            "Paramètres hors limites",
        )
    }
    pub fn load(c: &Connection, a: &str) -> R<Self> {
        let v = last(c, "monitoring_settings", a)?;
        if v.is_null() {
            return Ok(Self::default());
        }
        let p: Self = serde_json::from_value(v)?;
        p.validate()?;
        Ok(p)
    }
    pub(super) fn allowed(&self, at: i64, hour: i64) -> bool {
        let (a, b) = (self.quiet_from, self.quiet_to);
        self.mode != "silent"
            && self.muted <= at
            && !(if a <= b {
                hour >= a && hour < b
            } else {
                hour >= a || hour < b
            })
    }
    #[cfg(test)]
    pub fn permits(&self, event: &Value, at: i64, hour: i64) -> bool {
        if !self.allowed(at, hour) {
            return false;
        }
        self.matches(event)
    }
    pub(super) fn matches(&self, event: &Value) -> bool {
        if event["excepted"] == true || reviews::accepted(event) {
            return false;
        }
        let level = text(&event["level"]);
        if level == "NORMAL" {
            return self.recovery;
        }
        match self.mode.as_str() {
            "minimal" => level == "CRITICAL",
            "balanced" => matches!(level, "SUSPICIOUS" | "CRITICAL"),
            "advanced" => matches!(level, "SUSPICIOUS" | "CRITICAL" | "REVIEW" | "UNKNOWN"),
            "custom" => {
                self.levels.iter().any(|s| s == level)
                    && [(&self.categories, "rule"), (&self.confidence, "confidence")]
                        .iter()
                        .all(|(list, k)| {
                            list.is_empty() || list.iter().any(|x| x == text(&event[*k]))
                        })
            }
            _ => false,
        }
    }
}
pub use super::delivery::{delivery, send};
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modes() {
        let e = json!({"level":"CRITICAL","rule":"sip","confidence":"high"});
        let mut p = Policy::default();
        assert!(!p.permits(&e, 1, 1));
        for m in ["minimal", "balanced", "advanced"] {
            p.mode = m.into();
            assert!(p.permits(&e, 1, 1));
        }
        p.mode = "custom".into();
        p.levels.push("CRITICAL".into());
        p.categories.push("network".into());
        assert!(!p.permits(&e, 1, 1));
        p.categories.clear();
        p.quiet_from = 22;
        p.quiet_to = 7;
        assert!(!p.permits(&e, 1, 1));
        assert!(p.permits(&e, 1, 13));
        p.muted = 100;
        assert!(!p.permits(&e, 1, 13));
    }
}
