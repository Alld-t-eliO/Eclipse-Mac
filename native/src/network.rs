use crate::{
    ask, audit, guard, ssh,
    state::{self, infra, text, Profile},
    support::*,
    term::*,
};
use serde_json::{json, Value};
use std::{process::Command, time::Duration};
fn simple(s: &str, more: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || more.contains(b as char))
}
pub fn folder(s: &str) -> R<&str> {
    let s = s.trim_end_matches('/');
    require(
        s.starts_with('/')
            && s[1..].split('/').all(|c| {
                !matches!(c, "" | "." | "..")
                    && c.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+@-".contains(&b))
            }),
        "Utiliser un chemin distant absolu sans espace ni '..'",
    )?;
    Ok(s)
}
fn get<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
pub fn validate(v: &Value) -> R {
    let n = get(v, "name");
    let host = get(v, "host");
    let user = get(v, "user");
    require(
        simple(n, "._-")
            && n.len() <= 40
            && n.as_bytes()[0].is_ascii_alphanumeric()
            && !matches!(n.to_lowercase().as_str(), "local" | "localhost" | "mac"),
        "Valeur incorrecte · nom de profil",
    )?;
    require(
        simple(host, ".-_:")
            && host.len() <= 253
            && (!host.contains(':') || host.parse::<std::net::Ipv6Addr>().is_ok())
            && (user.is_empty() || simple(user, ".-_")),
        "Valeur incorrecte · hôte ou compte",
    )?;
    require(
        v["port"].is_null() || v["port"].as_u64().is_some_and(|x| (1..=65535).contains(&x)),
        "Valeur incorrecte · port",
    )?;
    for k in ["role", "tls", "identity", "kind", "folder", "user"] {
        if let Some(x) = v.get(k) {
            require(x.is_string(), "Texte attendu")?;
        }
    }
    require(
        matches!(
            v["role"].as_str().unwrap_or("monitor"),
            "admin" | "operator" | "backup" | "monitor"
        ) && matches!(v["kind"].as_str().unwrap_or("linux"), "linux" | "nas"),
        "Valeur incorrecte · rôle ou type de machine",
    )?;
    if !get(v, "folder").is_empty() {
        folder(get(v, "folder"))?;
    }
    if !get(v, "identity").is_empty() {
        let identity = path(get(v, "identity"))?;
        require(
            !identity.to_string_lossy().contains(['%', '$']),
            "Chemin de clé SSH avec substitution",
        )?;
    }
    let tls = get(v, "tls");
    require(
        tls.is_empty() || (simple(tls, ".-") && tls.len() <= 252),
        "Valeur incorrecte · nom TLS",
    )
}
fn allowed(role: &str, op: &str) -> bool {
    crate::authorization::remote(role, op).is_some()
}
pub fn current(p: &Profile) -> R {
    require(
        state::read_profiles(false)?
            .iter()
            .any(|q| q.name == p.name && q.tag == p.tag && q.raw == p.raw),
        "Profil modifié. Sélectionner à nouveau",
    )
}
fn fields(p: &Profile, op: &str) -> R<Vec<String>> {
    let v = &p.raw;
    let key = if get(v, "identity").is_empty() {
        String::new()
    } else {
        let k = path(get(v, "identity"))?;
        ssh::check_file(&k, true)?;
        k.to_string_lossy().into_owned()
    };
    Ok(vec![
        op.to_owned(),
        text(&v["host"]).into(),
        get(v, "user").into(),
        v["port"]
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or_default(),
        key,
    ])
}
fn command(p: &Profile, op: &str, cid: &str) -> R<Command> {
    ssh::check_file(&state::home().join(".ssh/known_hosts"), false)?;
    let mut args = if matches!(op, "probe" | "volumes" | "inventory" | "backup") {
        let mut a = ssh::plan(&fields(p, if op == "backup" { "probe" } else { op })?)?;
        if op == "backup" {
            a.pop();
            a.push(format!("tar -C {} -cf - .", folder(get(&p.raw, "folder"))?));
        }
        a.insert(0, "/usr/bin/ssh".into());
        a
    } else {
        let mut f = fields(p, op)?;
        f.push(cid.to_owned());
        ssh::transport(&f)?
    };
    let mut c = Command::new(args.remove(0));
    c.env_clear()
        .env("HOME", state::home())
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    if let Some(socket) =
        std::env::var_os("SSH_AUTH_SOCK").filter(|v| ssh::agent_socket(std::path::Path::new(v)))
    {
        c.env("SSH_AUTH_SOCK", socket);
    }
    for name in ["TERM", "LANG", "LC_CTYPE"] {
        if let Some(value) = std::env::var_os(name) {
            c.env(name, value);
        }
    }
    c.args(args);
    Ok(c)
}
pub fn request(p: &Profile, op: &str, a: &[&str]) -> R<String> {
    current(p)?;
    let role = p.raw["role"].as_str().unwrap_or("monitor");
    let access = crate::authorization::remote(role, op)
        .ok_or_else(|| err("Action interdite pour ce rôle"))?;
    let mut label = format!("{} · {op}", p.name);
    if matches!(op, "stats" | "top" | "logs" | "start" | "stop" | "restart") {
        require(
            a.len() == 2 && crate::remote::id(a[0]),
            "Valeur incorrecte · conteneur",
        )?;
        let short = &a[0][..12];
        label.push_str(&format!(" {short}"));
        require(
            matches!(op, "stats" | "top" | "logs") || a[1] == format!("{op} {} {short}", p.name),
            "Valeur incorrecte · confirmation",
        )?;
    }
    let upload = if op == "put" {
        let [src, dst] = a else {
            return Err(err("Paramètres d’envoi incorrects"));
        };
        Some(crate::sftp::Upload::prepare(src, dst, &p.name)?)
    } else {
        None
    };
    if access != crate::authorization::Access::Read && !crate::authorization::autonomous(role, op) {
        guard::unlock(crate::authorization::Operation::Remote, &label)?;
    }
    audit::logged(
        &format!("infra-{op}"),
        json!({"profile":p.name,"revision":p.tag,"container":a.first().filter(|v| crate::remote::id(v)).map(|v| &v[..12])}),
        || {
            current(p)?;
            let result = match (op, a) {
                ("ssh" | "sftp", []) => {
                    require(command(p, op, "")?.status()?.success(), "Échec de session")?;
                    Ok(String::new())
                }
                ("browse", [dir]) => {
                    let dir = if *dir == "/" { "/" } else { folder(dir)? };
                    capture(
                        command(p, "batch", "")?,
                        format!("@cd {dir}\n@ls -lan\n").as_bytes(),
                        20,
                    )
                }
                ("ls", [dir]) => capture(
                    command(p, "batch", "")?,
                    format!(
                        "ls -la {}\n",
                        if *dir == "/" || dir.is_empty() {
                            "/"
                        } else {
                            folder(dir)?
                        }
                    )
                    .as_bytes(),
                    20,
                ),
                ("get", [src, dst]) => {
                    let dir = path(if dst.is_empty() { "~/Downloads" } else { dst })?;
                    crate::files::inside(&dir.join("eclipse-download"))?;
                    crate::sftp::receive(command(p, "batch", "")?, src, &dir, || current(p))
                }
                ("put", [_, _]) => upload
                    .as_ref()
                    .ok_or_else(|| err("Envoi non confirmé"))?
                    .send(command(p, "batch", "")?, || current(p)),
                ("backup", []) => crate::vault::backup(p, command(p, "backup", "")?),
                ("probe" | "inventory" | "volumes" | "list", []) => capture(
                    command(p, op, "")?,
                    &[],
                    if op == "probe" { 14 } else { 40 },
                ),
                ("stats" | "top" | "logs" | "start" | "stop" | "restart", [cid, _]) => {
                    capture(command(p, op, cid)?, &[], 40)
                }
                _ => Err(err("Valeur incorrecte · opération")),
            }?;
            if matches!(
                access,
                crate::authorization::Access::Read | crate::authorization::Access::Confidential
            ) {
                current(p)?;
            }
            Ok(result)
        },
    )
}
fn probe_addresses<T>(
    addresses: impl Iterator<Item = std::net::SocketAddr>,
    mut check: impl FnMut(std::net::SocketAddr, Duration) -> R<T>,
) -> Result<T, &'static str> {
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    let mut error = "DNS";
    for addr in addresses {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match check(addr, remaining.min(Duration::from_secs(5))) {
            Ok(value) => return Ok(value),
            Err(e) => {
                error = match e.to_string().as_str() {
                    "TLS" => "TLS",
                    "Certificate" | "DER" => "CERT",
                    _ if matches!(error, "TLS" | "CERT") => error,
                    _ => "TCP",
                }
            }
        }
    }
    Err(error)
}
fn tls(host: &str) -> Result<(i64, u64), &'static str> {
    use std::net::ToSocketAddrs;
    let addresses = (host, 443).to_socket_addrs().map_err(|_| "DNS")?;
    probe_addresses(addresses, |addr, timeout| tls_at(host, addr, timeout))
}
fn tls_at(host: &str, addr: std::net::SocketAddr, timeout: Duration) -> R<(i64, u64)> {
    use std::net::TcpStream;
    let start = std::time::Instant::now();
    let sock = TcpStream::connect_timeout(&addr, timeout)?;
    let tcp_ms = start.elapsed().as_millis() as u64;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let conn = native_tls::TlsConnector::new()
        .map_err(|_| err("TLS"))?
        .connect(host, sock)
        .map_err(|_| err("TLS"))?;
    let der = conn
        .peer_certificate()
        .ok()
        .flatten()
        .ok_or_else(|| err("Certificate"))?
        .to_der()
        .map_err(|_| err("DER"))?;
    let cert = openssl::x509::X509::from_der(&der).map_err(|_| err("DER"))?;
    let d = openssl::asn1::Asn1Time::days_from_now(0)?.diff(cert.not_after())?;
    Ok((
        (d.days as i64 * 86400 + d.secs as i64).div_euclid(86400),
        tcp_ms,
    ))
}
fn sample(s: &str) -> R<Value> {
    let mut v = json!({"at":now(),"error":"","cpu":null,"ram":null,"disk":null});
    let mut complete = false;
    for line in s.lines() {
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "name" => v["system"] = json!(safe(value)),
                "rx" | "tx" | "running_services" | "failed_services" => {
                    if let Ok(n) = value.parse::<u64>() {
                        v[key] = json!(n)
                    }
                }
                "probe" => complete = value == "complete",
                "cpu" | "ram" | "disk" => {
                    if let Ok(x) = value.parse::<f64>() {
                        if (0.0..=100.0).contains(&x) {
                            v[key] = json!(x)
                        }
                    }
                }
                _ => {}
            }
        }
    }
    require(
        complete && !get(&v, "system").is_empty(),
        "Sonde incomplète",
    )?;
    Ok(v)
}
pub fn fleet(one: Option<&Profile>) -> R<String> {
    let cfg = crate::vault::policy()?;
    let mut out = format!(
        "ECLIPSE/2\t{}\t{}\t{}\t{}\n",
        cfg["cpu"], cfg["ram"], cfg["disk"], cfg["tls_days"]
    );
    let profiles = if let Some(p) = one {
        vec![p.clone()]
    } else {
        state::read_profiles(false)?
    };
    let cfg = &cfg;
    for batch in profiles.chunks(4) {
        std::thread::scope(|scope| -> R {
            let workers: Vec<_> = batch
                .iter()
                .map(|p| scope.spawn(move || fleet_row(p, cfg)))
                .collect();
            for worker in workers {
                out.push_str(&worker.join().map_err(|_| err("Sonde interrompue"))??);
            }
            Ok(())
        })?;
    }
    Ok(out)
}
pub fn scheduled_status(p: &Profile) -> R<String> {
    let row = fleet_row(p, &crate::vault::policy()?)?;
    require(row.split('\t').nth(2) == Some("0"), "Probe failed")?;
    Ok(row)
}
fn fleet_row(p: &Profile, cfg: &Value) -> R<String> {
    let started = std::time::Instant::now();
    let mut v = request(p, "probe", &[])
        .and_then(|s| sample(&s))
        .unwrap_or_else(|_| json!({"at":now(),"error":"Probe failed","system":""}));
    v["probe_ms"] = json!(started.elapsed().as_millis() as u64);
    current(p)?;
    save(&infra().join("state").join(format!("{}.json", p.tag)), &v)?;
    let host = get(&p.raw, "tls");
    let days = if host.is_empty() {
        "-".into()
    } else {
        tls(host)
            .map(|(d, ms)| {
                v["tcp_ms"] = json!(ms);
                d.to_string()
            })
            .unwrap_or_else(String::from)
    };
    {
        v["tls"] = json!(days);
        let tls_alert = days != "-"
            && days
                .parse::<i64>()
                .map_or(true, |n| n <= cfg["tls_days"].as_i64().unwrap_or(30));
        crate::dashboard::sample(
            &p.tag,
            &v,
            cfg,
            tls_alert
                || v["failed_services"].as_u64().unwrap_or(0) > 0
                || !get(&v, "error").is_empty(),
        )?;
    }
    let metric = |k: &str| v[k].as_f64().map(|x| x.to_string()).unwrap_or("-".into());
    Ok(format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        p.name,
        p.raw["role"].as_str().unwrap_or("monitor"),
        u8::from(!get(&v, "error").is_empty()),
        metric("cpu"),
        metric("ram"),
        metric("disk"),
        days,
        v["failed_services"]
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or("-".into())
    ))
}
pub fn monitor(p: &Profile) -> R {
    let mut all = false;
    let mut auto = false;
    let mut alerts = false;
    let mut order = String::from("n");
    let mut rows = Vec::new();
    let mut refresh = true;
    loop {
        if refresh {
            rows = crate::fleet::parse(&fleet(if all { None } else { Some(p) })?)?;
            refresh = false;
        }
        crate::fleet::sort(&mut rows, &order);
        header("SURVEILLANCE // SSH + TLS");
        ui_line!("{}", crate::fleet::render(&rows, alerts));
        if auto {
            ui_line!("Auto · Entrée pour arrêter · actualisation dans 30 s");
            crate::cockpit::shell::refresh()?;
            if !crossterm::event::poll(Duration::from_secs(30))? {
                refresh = true;
                continue;
            }
            crossterm::event::read()?;
            auto = false;
        }
        let k = select(&entries(&[
            ("r", "Actualiser"),
            ("a", "Auto 30 s"),
            ("g", "Toutes les machines ou sélection"),
            (
                "f",
                if alerts {
                    "Tout afficher"
                } else {
                    "Alertes uniquement"
                },
            ),
            ("c", "Trier par CPU"),
            ("m", "Trier par RAM"),
            ("d", "Trier par disque"),
            ("n", "Trier par nom"),
            ("0", "Retour"),
        ]))?;
        match k.as_str() {
            "0" => return Ok(()),
            "a" => auto = true,
            "r" => refresh = true,
            "g" => {
                all = !all;
                refresh = true;
            }
            "f" => alerts = !alerts,
            "c" | "m" | "d" | "n" => order = k,
            _ => {}
        }
    }
}
pub fn edit(op: &str, p: Option<&Profile>) -> R {
    let file = infra().join("profiles.json");
    let initial = load(&file, json!([]))?;
    let mut data = initial.clone();
    let rows = data
        .as_array_mut()
        .ok_or_else(|| err("Registre de profils incorrect"))?;
    let mut row = if let Some(p) = p {
        current(p)?;
        p.raw.clone()
    } else {
        json!({"role":"monitor","kind":"linux"})
    };
    if op != "remove" {
        for key in [
            "name", "host", "user", "port", "identity", "kind", "folder", "role", "tls",
        ] {
            if key == "name" && p.is_some() {
                continue;
            }
            let old = if key == "port" {
                row[key].as_u64().map(|v| v.to_string()).unwrap_or_default()
            } else {
                get(&row, key).to_owned()
            };
            let label = if crate::desktop::active() {
                match key {
                    "name" => "Nom du profil",
                    "host" => "Adresse du serveur",
                    "user" => "Utilisateur SSH",
                    "port" => "Port SSH",
                    "identity" => "Chemin de la clé SSH",
                    "kind" => "Type (linux ou nas)",
                    "folder" => "Dossier de sauvegarde distant",
                    "role" => "Rôle (monitor, backup, operator ou admin)",
                    "tls" => "Domaine TLS facultatif",
                    _ => key,
                }
            } else {
                key
            };
            let input = ask(&format!("{label} [{}] · '-' pour effacer", safe(&old)))?;
            let val = if input.is_empty() {
                old
            } else if input == "-" {
                String::new()
            } else {
                input
            };
            row[key] = if key == "port" {
                if val.is_empty() {
                    Value::Null
                } else {
                    json!(val
                        .parse::<u16>()
                        .map_err(|_| err("Valeur incorrecte · port"))?)
                }
            } else {
                json!(val)
            };
        }
        validate(&row)?;
        ui_line!(
            "{} · {} · {}",
            text(&row["name"]),
            text(&row["host"]),
            text(&row["role"])
        );
    }
    let name = get(&row, "name").to_owned();
    if let Some(p) = p {
        rows.retain(|v| v != &p.raw);
    }
    require(
        !rows
            .iter()
            .any(|v| get(v, "name").eq_ignore_ascii_case(&name))
            && rows.len() < 256,
        "Doublon ou limite de profils atteinte",
    )?;
    if op != "remove" {
        rows.push(row);
    }
    confirm(&format!("{op} {name}"))?;
    guard::unlock(
        crate::authorization::Operation::Profile,
        &format!("{op} {name}"),
    )?;
    let _lock = lock(&file)?;
    require(
        initial == load(&file, json!([]))?,
        "Modification simultanée",
    )?;
    audit::logged(op, json!({"origin":"interactive","profile":name}), || {
        save(&file, &data)
    })
}
pub(crate) fn security_containers(p: &Profile) -> R<String> {
    current(p)?;
    require(
        allowed(get(&p.raw, "role"), "list"),
        "Rôle Docker insuffisant",
    )?;
    let data = capture(command(p, "list", "")?, &[], 20)?;
    current(p)?;
    Ok(data)
}
// Fixed, read-only extension of the existing batch probe. No user command or forwarding.
pub(crate) fn security_probe(p: &Profile, deep: bool) -> R<String> {
    current(p)?;
    validate(&p.raw)?;
    let user = get(&p.raw, "user");
    require(
        !user.is_empty()
            && !user.eq_ignore_ascii_case("root")
            && user != "0"
            && allowed(p.raw["role"].as_str().unwrap_or("monitor"), "probe"),
        "Compte SSH non privilégié explicite requis",
    )?;
    let mut args = ssh::plan(&fields(p, "probe")?)?;
    let probe = args.pop().ok_or_else(|| err("Sonde absente"))?;
    let extra = if deep {
        include_str!("adaptive/inventory.cmd")
    } else {
        ""
    };
    let c = command(p, "probe", "")?;
    let mut clean = Command::new(c.get_program());
    clean.env_clear();
    for (k, v) in c.get_envs() {
        if let Some(v) = v {
            clean.env(k, v);
        }
    }
    clean.args(args).arg(format!(
        "test \"$(id -u)\" -gt 0 || exit 77\n{probe}\n{extra}\nprintf 'end=1\\n'"
    ));
    let data = capture(clean, &[], 25)?;
    current(p)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback() {
        let a = ([127, 0, 0, 1], 443).into();
        let b = ([127, 0, 0, 2], 443).into();
        assert_eq!(
            probe_addresses([a, b].into_iter(), |addr, _| require(addr == b, "offline")),
            Ok(())
        );
        assert_eq!(
            probe_addresses(std::iter::empty(), |_, _| Ok(())),
            Err("DNS")
        );
    }
    #[test]
    fn roles() {
        assert!(!allowed("monitor", "ssh"));
        assert!(!allowed("operator", "browse"));
        assert!(allowed("admin", "browse"));
        assert!(!allowed("backup", "stats"));
        assert!(allowed("operator", "stats"));
        assert!(!allowed("operator", "get"));
        assert!(allowed("backup", "backup"));
        assert!(allowed("operator", "restart"));
        assert!(!allowed("admin", "unknown"));
    }
    #[test]
    fn paths() {
        for bad in ["/", "../foo", "/tmp/../x", "/a\nget /tmp", "/a *"] {
            assert!(folder(bad).is_err());
        }
    }
    #[test]
    fn probes() {
        assert!(sample("cpu=12").is_err());
        let v =
            sample("rx=8192\nfailed_services=2\ntx=-1\ncpu=101\nram=0\nname=Linux\nprobe=complete")
                .unwrap();
        assert!(v["cpu"].is_null());
        assert_eq!(v["ram"], 0.0);
        assert_eq!(v["rx"], 8192);
        assert_eq!(v["failed_services"], 2);
        assert!(v["tx"].is_null());
    }
}
