use crate::{audit, guard, network, remote, security, state, support::*, term::safe};
use serde_json::{json, Value};
use std::{os::unix::fs::FileTypeExt, path::Path, process::Command};

pub fn reference(report: &Value, index: usize) -> String {
    state::digest(
        format!(
            "{}:{index}:{}",
            report["created_at"], report["findings"][index]
        )
        .as_bytes(),
    )
}

fn finding(key: &str) -> R<(Value, String)> {
    let report = security::latest()?;
    let items = report["findings"]
        .as_array()
        .ok_or_else(|| err("Rapport invalide"))?;
    let index = (0..items.len())
        .find(|&i| reference(&report, i) == key)
        .ok_or_else(|| err("Rapport modifié. Actualise les contrôles."))?;
    Ok((
        items[index].clone(),
        state::text(&report["created_at"]).to_owned(),
    ))
}

fn client() -> R<Command> {
    let socket = [
        state::home().join(".docker/run/docker.sock"),
        "/var/run/docker.sock".into(),
        state::home().join(".colima/default/docker.sock"),
        state::home().join(".orbstack/run/docker.sock"),
    ]
    .into_iter()
    .find(|p| p.metadata().is_ok_and(|m| m.file_type().is_socket()))
    .ok_or_else(|| err("Aucun socket local actif. Lance Docker Desktop puis actualise."))?;
    let binary = [
        "/Applications/Docker.app/Contents/Resources/bin/docker",
        "/opt/homebrew/bin/docker",
        "/usr/local/bin/docker",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .ok_or_else(|| err("Client Docker introuvable sur ce Mac."))?;
    let mut c = Command::new(binary);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["--host", &format!("unix://{}", socket.display())]);
    Ok(c)
}
pub(crate) fn docker_security() -> R<String> {
    local(&["info", "--format", "{{json .SecurityOptions}}"], 5)
}
fn local(args: &[&str], timeout: u64) -> R<String> {
    let mut cmd = client()?;
    cmd.args(args);
    if args.first() == Some(&"logs") {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::dup2(libc::STDOUT_FILENO, libc::STDERR_FILENO) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    capture(cmd, &[], timeout).map_err(|e| {
        err(&format!(
            "Docker local · {e}. Vérifie le moteur et l’état du conteneur."
        ))
    })
}
fn containers(data: &str) -> R<Vec<Value>> {
    data.lines().map(|line|{
 let c=remote::Container::try_from(line)?;
 let tone=match c.status.split_whitespace().next().unwrap_or_default(){
 "Up" if c.status.contains("unhealthy")||c.status.contains("Paused")=>"warning",
 "Up"=>"ok","Dead"=>"error",_=>"warning"};
 Ok(json!({"title":safe(c.name),"detail":safe(c.image),"status":safe(c.status),"tone":tone,"revision":c.id}))
 }).collect()
}
pub fn local_list() -> R<Vec<Value>> {
    containers(&local(
        &[
            "ps",
            "-a",
            "--no-trunc",
            "--format",
            "{{.ID}}|{{.Names}}|{{.Status}}|{{.Image}}",
        ],
        4,
    )?)
}
fn docker(host: &str, tag: &str, op: &str, cid: &str, confirmation: &str) -> R<Value> {
    let write = matches!(op, "start" | "stop" | "restart");
    require(
        (op == "list" && cid.is_empty())
            || ((write || matches!(op, "stats" | "logs" | "top")) && remote::id(cid)),
        "Requête Docker incorrecte",
    )?;
    require(
        host.is_empty() == tag.is_empty() && (write || confirmation.is_empty()),
        "Cible ou confirmation incorrecte",
    )?;
    let target = if host.is_empty() { "Mac" } else { host };
    if write {
        require(
            confirmation == format!("{op} {target} {}", &cid[..12]),
            "Confirmation incorrecte",
        )?;
    }
    let result = if !host.is_empty() {
        let profile = state::read_profiles(false)?
            .into_iter()
            .find(|p| p.name == host && p.tag == tag)
            .ok_or_else(|| err("Profil modifié ou retiré. Relis les profils."))?;
        let params = [cid, confirmation];
        let text = network::request(&profile, op, if op == "list" { &[] } else { &params })
            .map_err(|e| {
                err(&format!(
                    "{e} · Vérifie SSH, les droits et le moteur Docker rootless du profil."
                ))
            })?;
        if op == "list" {
            return Ok(json!({"items":containers(&text)?}));
        }
        text
    } else {
        require(tag.is_empty(), "Cible incorrecte")?;
        match op {
            "list" => return Ok(json!({"items":local_list()?})),
            "stats" => {
                let health=local(&["inspect","--type","container","--format","État {{.State.Status}} · santé {{if .State.Health}}{{.State.Health.Status}}{{else}}non configurée{{end}}\nPorts {{json .NetworkSettings.Ports}}",cid],6)?;
                let stats=local(&["stats","--no-stream","--format","CPU {{.CPUPerc}} · RAM {{.MemUsage}} ({{.MemPerc}}) · réseau {{.NetIO}} · disque {{.BlockIO}} · PID {{.PIDs}}",cid],12)?;
                format!("{health}\n{stats}")
            }
            "top" => local(&["top", cid, "-eo", "pid,ppid,pcpu,rss,comm"], 8)?,
            _ => {
                let short = &cid[..12];
                guard::unlock(
                    crate::authorization::Operation::Docker,
                    &format!("Docker · Mac · {op} {short}"),
                )?;
                audit::logged(
                    &format!("docker-{op}"),
                    json!({"origin":"interactive","container":short}),
                    || {
                        if op == "logs" {
                            local(&["logs", "--tail", "80", cid], 12)
                        } else {
                            local(&[op, cid], 40)
                        }
                    },
                )?
            }
        }
    };
    let text = result.lines().map(safe).collect::<Vec<_>>().join("\n");
    Ok(json!({"text":text}))
}
fn handle(args: &[&str]) -> R<Value> {
    require(
        args.len() <= 6
            && args
                .iter()
                .all(|arg| arg.len() <= 4096 && !arg.contains(['\r', '\n', '\0'])),
        "Paramètres incorrects",
    )?;
    match args {
        ["docker", host, tag, op, cid, token] => docker(host, tag, op, cid, token),
        #[cfg(target_os = "macos")]
        ["process", key, token, confirm] => {
            let (f, at) = finding(key)?;
            crate::processes::inspect(&f, &at, token, confirm)
        }
        ["result", id] => crate::execution::replay(id),
        ["scan"] => {
            security::scan(false)?;
            Ok(json!({"text":"Rapport actualisé"}))
        }
        _ => Err(err("Requête inconnue")),
    }
}
#[test]
fn rejects_mixed_docker_targets_before_access() {
    for args in [
        ["docker", "", "tag", "list", "", ""],
        ["docker", "fixture", "", "list", "", ""],
        ["docker", "", "", "list", "", "unexpected"],
    ] {
        assert_eq!(
            handle(&args).unwrap_err().to_string(),
            "Cible ou confirmation incorrecte"
        );
    }
    assert!(handle(&["result", &"x".repeat(4097)]).is_err());
}
pub fn dispatch(args: &[&str]) -> R {
    let result = handle(args).unwrap_or_else(|e| json!({"error":safe(&e.to_string())}));
    println!("{result}");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn docker_bounds() {
        let id = "a".repeat(64);
        let rows = containers(&format!(
            "{id}|demo|Up 3 hours|sample\n{id}|two|Exited (0)|image"
        ))
        .unwrap();
        assert_eq!(rows[0]["tone"], "ok");
        assert_eq!(rows[1]["tone"], "warning");
        assert!(containers("demo|bad|running|image").is_err());
        for op in ["stop", "restart", "start", "rm", "exec"] {
            assert!(docker("", "", op, &id, "").is_err());
        }
        assert!(docker("", "", "logs", ";echo", "").is_err());
    }
}
