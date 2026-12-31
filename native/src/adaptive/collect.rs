use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
};
type Facts = BTreeMap<String, Vec<String>>;
#[derive(Default, serde::Serialize)]
pub struct Sample {
    pub facts: Facts,
    pub metrics: BTreeMap<String, f64>,
    pub missing: BTreeSet<String>,
    pub context: String,
    pub critical: BTreeSet<String>,
}
impl Sample {
    fn add(&mut self, group: &str, raw: &str) {
        let lines = self.facts.entry(group.into()).or_default();
        for line in raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if line.len() > 512
                || lines.len() >= 4096
                || line
                    .chars()
                    .any(|c| c.is_control() && !c.is_ascii_whitespace())
            {
                self.missing.insert(group.into());
                return;
            }
            lines.push(line.replace('\t', " "));
        }
    }
    fn command(&mut self, k: &str, path: &str, args: &[&str]) {
        match run(path, args) {
            Ok(v) if !v.trim().is_empty() => self.add(k, &v),
            _ => {
                self.missing.insert(k.into());
            }
        }
    }
    pub fn hashes(&self) -> Value {
        let mut out = json!({});
        for (k, v) in &self.facts {
            if k != "certificate" && !v.is_empty() && !self.missing.contains(k) {
                out[k] = json!(state::digest(&serde_json::to_vec(v).unwrap()))
            }
        }
        out
    }
    fn docker(&mut self, p: Option<&state::Profile>) -> R {
        let mut active = 0;
        if let Some(p) = p {
            require(
                matches!(p.raw["role"].as_str(), Some("operator" | "admin")),
                "Rôle",
            )?;
            let raw = crate::network::security_containers(p)?;
            for line in raw.lines() {
                let row = crate::remote::Container::try_from(line)?;
                require(
                    row.name.len() < 128
                        && row.image.len() < 256
                        && line.is_ascii()
                        && !line.chars().any(char::is_control),
                    "Conteneur invalide",
                )?;
                self.add("docker", &format!("{} {} {}", row.id, row.name, row.image));
                active +=
                    usize::from(row.status.starts_with("Up") && !row.status.contains("unhealthy"));
            }
        } else {
            for row in crate::inspection::local_list()? {
                self.add(
                    "docker",
                    &format!("{} {} {}", row["revision"], row["title"], row["detail"]),
                );
                active += usize::from(row["tone"] == "ok");
            }
        }
        self.metrics
            .insert("running_containers".into(), active as f64);
        if !self.facts.contains_key("docker") {
            self.add("docker", "0")
        }
        Ok(())
    }
}
fn parse(raw: &str) -> R<Sample> {
    require(
        raw.len() <= 524288 && raw.lines().last() == Some("end=1"),
        "Sonde incomplète",
    )?;
    let mut s = Sample::default();
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| err("Sonde non conforme"))?;
        require(
            !v.is_empty()
                && v.len() <= 512
                && v.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || b" ._:/@%+-[]~".contains(&b)
                        || (k == "listener" && b == b'*')
                }),
            "Champ distant invalide",
        )?;
        if !matches!(
            k,
            "service" | "timer" | "listener" | "interface" | "package" | "process" | "integrity"
        ) {
            require(seen.insert(k), "Champ répété")?
        }
        match k {
            "name" | "kernel" | "account" | "service" | "timer" | "listener" | "interface"
            | "package" | "process" | "integrity" => s.add(k, v),
            "cpu" | "ram" | "disk" | "rx" | "tx" | "running_services" | "failed_services"
            | "swap" | "processes" | "recent_processes" => {
                let n = v.parse::<f64>().map_err(|_| err("Mesure invalide"))?;
                require(
                    n.is_finite()
                        && n >= 0.
                        && if matches!(k, "cpu" | "ram" | "disk") {
                            n <= 100.
                        } else {
                            n.fract() == 0. && n <= u64::MAX as f64
                        },
                    "Mesure hors limites",
                )?;
                s.metrics.insert(k.into(), n);
            }
            "probe" if v == "complete" => {}
            "end" if v == "1" => {}
            _ => return Err(err("Champ inconnu")),
        }
    }
    require(
        seen.contains("probe") && seen.contains("name"),
        "Sonde incomplète",
    )?;
    Ok(s)
}
fn elapsed_seconds(raw: &str) -> Option<u64> {
    let (days, clock) = raw.split_once('-').unwrap_or(("0", raw));
    let mut n = 0u64;
    for part in clock.split(':') {
        n = n.checked_mul(60)?.checked_add(part.parse().ok()?)?
    }
    n.checked_add(days.parse::<u64>().ok()?.checked_mul(86400)?)
}
fn process_snapshot(s: &mut Sample, raw: &str, deep: bool) {
    let mut ages = Vec::new();
    for line in raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let Some((elapsed, command)) = line.split_once(char::is_whitespace) else {
            s.missing.insert("process".into());
            continue;
        };
        let command = command.trim_start();
        let Some((uid, path)) = command.split_once(char::is_whitespace) else {
            s.missing.insert("process".into());
            continue;
        };
        if uid.parse::<u32>().is_err() || path.trim().is_empty() {
            s.missing.insert("process".into());
            continue;
        }
        if deep {
            s.add("process", command);
        }
        if let Some(age) = elapsed_seconds(elapsed) {
            ages.push(age);
        }
        let name = path.trim().rsplit('/').next().unwrap_or("");
        if matches!(name, "rustc" | "swift-frontend" | "clang" | "cargo") {
            s.context = "compilation".into();
        }
        if matches!(name, "backupd" | "restic" | "borg" | "rsync") {
            s.context = "sauvegarde".into();
        }
    }
    if deep && !s.facts.contains_key("process") {
        s.missing.insert("process".into());
    }
    if !ages.is_empty() {
        let n = ages.len();
        s.metrics.insert("processes".into(), n as f64);
        s.metrics.insert(
            "recent_processes".into(),
            ages.iter().filter(|n| **n < 60).count() as f64,
        );
        let median = *ages.select_nth_unstable(n / 2).1;
        s.metrics.insert("median_runtime_s".into(), median as f64);
    }
}
fn local(deep: bool) -> Sample {
    let mut s = Sample::default();
    for (k, v) in ["cpu", "ram", "disk"]
        .into_iter()
        .zip(crate::local::desktop_metrics())
    {
        if let Some(n) = v {
            s.metrics.insert(k.into(), n);
        }
    }
    if let Ok(v) = run("/usr/sbin/sysctl", &["-n", "vm.swapusage"]) {
        if let Some(n) = v
            .split("used =")
            .nth(1)
            .and_then(|x| x.split_whitespace().next())
            .and_then(|x| x.strip_suffix('M'))
            .and_then(|x| x.parse::<f64>().ok())
        {
            s.metrics.insert("swap".into(), n);
        }
    }
    if let Ok(v) = run("/usr/sbin/netstat", &["-ibn"]) {
        let mut rx = 0.;
        let mut tx = 0.;
        let mut valid = false;
        for line in v.lines() {
            let f = line.split_whitespace().collect::<Vec<_>>();
            if f.len() >= 10 && f[2].starts_with("<Link#") && !f[0].starts_with("lo") {
                if let (Ok(a), Ok(b)) = (f[6].parse::<u64>(), f[9].parse::<u64>()) {
                    rx += a as f64;
                    tx += b as f64;
                    valid = true;
                }
            }
        }
        if valid {
            s.metrics.insert("rx".into(), rx);
            s.metrics.insert("tx".into(), tx);
        }
    }
    match run("/bin/ps", &["-axo", "etime=,uid=,comm="]) {
        Ok(v) => process_snapshot(&mut s, &v, deep),
        Err(_) if deep => {
            s.missing.insert("process".into());
        }
        _ => {}
    }
    if let Ok(v) = run(
        "/usr/sbin/sysctl",
        &["-n", "kern.memorystatus_vm_pressure_level"],
    ) {
        if let Ok(level) = v.trim().parse::<u32>() {
            s.metrics.insert("pressure".into(), level as f64);
        }
    }
    if let Ok(v) = run("/usr/sbin/iostat", &["-Id", "-c", "1"]) {
        if let Some(row) = v.lines().last() {
            let values: Vec<_> = row.split_whitespace().collect();
            if !values.is_empty() && values.len() % 3 == 0 {
                if let Some(total) = values
                    .chunks_exact(3)
                    .map(|d| d[2].parse::<f64>().ok())
                    .sum::<Option<f64>>()
                {
                    s.metrics.insert("disk_MB".into(), total);
                }
            }
        }
    }
    if !deep {
        return s;
    }
    for (k, cmd, args) in [
        ("system", "/usr/bin/sw_vers", &["-productVersion"][..]),
        (
            "hardware",
            "/usr/sbin/sysctl",
            &["hw.model", "hw.memsize", "hw.logicalcpu"],
        ),
        ("account", "/usr/bin/id", &["-G"]),
        ("interface", "/sbin/ifconfig", &["-l"]),
        (
            "firewall",
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"],
        ),
        ("sip", "/usr/bin/csrutil", &["status"]),
        ("filevault", "/usr/bin/fdesetup", &["status"]),
        ("gatekeeper", "/usr/sbin/spctl", &["--status"]),
        ("ssh", "/usr/sbin/systemsetup", &["-getremotelogin"]),
    ] {
        s.command(k, cmd, args);
        if let Some(v) = s.facts.get(k) {
            let text = v.join(" ").to_lowercase();
            if text.contains("administrator access")
                || text.contains("permission denied")
                || matches!(k, "sip" | "filevault" | "firewall" | "gatekeeper")
                    && !(text.contains("enabled")
                        || text.contains("disabled")
                        || text.contains("filevault is on")
                        || text.contains("filevault is off"))
            {
                s.missing.insert(k.into());
            } else if matches!(k, "sip" | "filevault" | "firewall" | "gatekeeper")
                && (text.contains("disabled") || text.contains("filevault is off"))
            {
                s.critical.insert(k.into());
            }
        }
    }
    if let Ok(data) = run(
        "/usr/sbin/lsof",
        &["-nP", "-iTCP", "-sTCP:LISTEN", "-FcuPn"],
    ) {
        let mut who = String::new();
        let mut uid = String::new();
        for line in data.lines() {
            if let Some(v) = line.strip_prefix('c') {
                who = v.into()
            } else if let Some(v) = line.strip_prefix('u') {
                uid = v.into()
            } else if let Some(v) = line.strip_prefix('n') {
                s.add("listener", &format!("{who} {uid} {v}"));
            }
        }
    }
    if !s.facts.contains_key("listener") {
        s.missing.insert("listener".into());
    }
    if let Ok(data) = run("/bin/launchctl", &["list"]) {
        for l in data.lines().skip(1) {
            if let Some(v) = l.split_whitespace().nth(2) {
                s.add("service", v)
            }
        }
    } else {
        s.missing.insert("service".into());
    }
    for (k, dir) in [
        ("applications", "/Applications".into()),
        ("persistence", "/Library/LaunchDaemons".into()),
        ("persistence", "/Library/LaunchAgents".into()),
        ("persistence", state::home().join("Library/LaunchAgents")),
        ("backup", crate::files::recovery()),
    ] {
        if let Ok(entries) = fs::read_dir(&dir) {
            let before = s.facts.get(k).map_or(0, Vec::len);
            for (idx, e) in entries.take(4097).enumerate() {
                if idx >= 4096 {
                    s.missing.insert(k.into());
                    break;
                }
                let Ok(e) = e else {
                    s.missing.insert(k.into());
                    continue;
                };
                let name = e.file_name().to_string_lossy().to_string();
                if (k == "applications" && !name.ends_with(".app"))
                    || (k == "backup" && !name.starts_with("snapshot-"))
                {
                    continue;
                }
                if let Ok(m) = fs::symlink_metadata(e.path()) {
                    s.add(
                        k,
                        &format!("{} {} {:o}", e.path().display(), m.uid(), m.mode() & 0o7777),
                    );
                } else {
                    s.missing.insert(k.into());
                }
            }
            if s.facts.get(k).map_or(0, Vec::len) == before {
                s.add(k, &format!("{} · 0", dir.display()));
            }
        } else {
            s.missing.insert(k.into());
        }
    }
    for path in [
        "/private/etc/hosts",
        "/private/etc/ssh/sshd_config",
        "/usr/bin/ssh",
        "/bin/launchctl",
        "/usr/bin/sudo",
    ] {
        let data = state::bytes(std::path::Path::new(path));
        if let (Ok(b), Ok(m)) = (data, fs::symlink_metadata(path)) {
            let signature = if path.starts_with("/private/") {
                "config"
            } else if run("/usr/bin/codesign", &["--verify", "--strict", path]).is_ok() {
                "valid"
            } else {
                "unverified"
            };
            s.add(
                "integrity",
                &format!(
                    "{path} {} {:o} {signature} {}",
                    m.uid(),
                    m.mode() & 0o7777,
                    state::digest(&b)
                ),
            );
        } else {
            s.missing.insert("integrity".into());
        }
    }
    s
}
pub fn take(asset: &str, deep: bool) -> R<Sample> {
    let p = if asset == "mac" {
        None
    } else {
        Some(profile(asset)?)
    };
    let mut s = match p.as_ref() {
        None => local(deep),
        Some(p) => parse(&crate::network::security_probe(p, deep)?)?,
    };
    if deep {
        if let Some(p) = p.as_ref() {
            for group in [
                "kernel",
                "account",
                "service",
                "listener",
                "integrity",
                "interface",
                "process",
                "timer",
                "package",
            ] {
                if !s.facts.contains_key(group) {
                    s.missing.insert(group.into());
                }
            }
            if let Some(cache) = state::json(&crate::dashboard::history(&p.tag))
                .ok()
                .and_then(|v| v.as_array()?.last().cloned())
            {
                if let Some(days) = cache["tls"].as_str().and_then(|s| s.parse::<i64>().ok()) {
                    if let Some(when) = cache["at"]
                        .as_str()
                        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
                        .and_then(|t| t.as_second().checked_add(days.checked_mul(86400)?))
                    {
                        s.add(
                            "certificate",
                            &format!(
                                "TLS · estimation cache {} · expiration approximative jour UTC {}",
                                text(&cache["at"]),
                                when.div_euclid(86400)
                            ),
                        );
                    }
                }
            }
            if !s.facts.contains_key("certificate") {
                s.missing.insert("certificate".into());
            }
        }
    }
    if deep && s.docker(p.as_ref()).is_err() {
        s.facts.remove("docker");
        s.missing.insert("docker".into());
    }
    for k in ["cpu", "ram", "disk"] {
        if !s.metrics.contains_key(k) {
            s.missing.insert(k.into());
        }
    }
    for v in s.facts.values_mut() {
        v.sort();
        v.dedup();
    }
    require(
        serde_json::to_vec(&s)?.len() <= 1024 * 1024,
        "Inventaire trop volumineux",
    )?;
    Ok(s)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted() {
        for b in [
            "",
            "cpu=NaN",
            "cpu=120",
            "ram=4\nram=7",
            "package=$(id)",
            "timer=a\u{1b}",
            "x=0",
        ] {
            assert!(parse(&format!("name=Linux\n{b}\nprobe=complete\nend=1")).is_err())
        }
        assert!(parse("name=Linux\nlistener=*:443\nswap=42\nprobe=complete\nend=1").is_ok());
        assert!(parse("name=Linux\ncpu=4\nprobe=complete\nend=1").is_ok())
    }
}

#[test]
fn combined_process_fields() {
    let mut sample = Sample::default();
    process_snapshot(
        &mut sample,
        "  00:31    501 /Applications/Test A\n00:58 bad cmd",
        true,
    );
    assert_eq!(sample.facts["process"], ["501 /Applications/Test A"]);
    assert!(sample.missing.contains("process"));
}
