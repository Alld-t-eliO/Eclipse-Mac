//! OpenSSH plans for stored endpoints.
use crate::support::{require, R};
use std::{
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

pub fn check_file(path: &Path, identity: bool) -> R {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Dossier SSH absent"))?;
    let dir = parent.symlink_metadata()?;
    let uid = unsafe { libc::geteuid() };
    require(
        dir.is_dir()
            && parent.canonicalize()? == parent
            && (dir.uid() == uid || dir.uid() == 0)
            && dir.mode() & 0o022 == 0,
        "Dossier SSH lié, modifiable par un tiers ou propriétaire incorrect",
    )?;
    let m = path.symlink_metadata().map_err(|_| {
        io::Error::other(if identity {
            "Identité SSH inaccessible"
        } else {
            "~/.ssh/known_hosts inaccessible · faire vérifier la clé du serveur avant la connexion"
        })
    })?;
    require(
        m.is_file()
            && m.uid() == uid
            && m.nlink() == 1
            && m.mode() & 0o022 == 0
            && (!identity || m.mode() & 0o077 == 0),
        if identity {
            "Identité SSH non privée ou liée · vérifier le propriétaire et les droits (600 ou 400)"
        } else {
            "Fichier known_hosts lié, modifiable par un tiers ou propriétaire incorrect"
        },
    )
}
pub fn agent_socket(path: &Path) -> bool {
    path.is_absolute()
        && path.canonicalize().is_ok_and(|p| {
            p.symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() })
        })
}

const OPTIONS: &[&str] = &[
    "-F",
    "/dev/null",
    "-oForwardAgent=no",
    "-oForwardX11=no",
    "-oClearAllForwardings=yes",
    "-oPermitLocalCommand=no",
    "-oRemoteCommand=none",
    "-oControlMaster=no",
    "-oControlPath=none",
    "-oConnectTimeout=6",
    "-oConnectionAttempts=1",
    "-oServerAliveInterval=15",
    "-oServerAliveCountMax=2",
    "-oStrictHostKeyChecking=yes",
    "-oUpdateHostKeys=no",
    "-oVerifyHostKeyDNS=no",
];
const AUTOMATED: &[&str] = &["-oBatchMode=yes", "-oRequestTTY=no", "-n", "-T"];

fn valid(s: &str, extra: &str) -> bool {
    !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

pub fn plan(fields: &[String]) -> io::Result<Vec<String>> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Valeur incorrecte · requête SSH",
        )
    };
    let [op, host, user, port, key] = fields else {
        return Err(bad());
    };
    let command = match op.as_str() {
        "probe" => include_str!("probe.cmd"),
        "volumes" => "LC_ALL=C df -Pk",
        "inventory" => include_str!("inventory.cmd"),
        _ => return Err(bad()),
    };
    if host.is_empty()
        || host.len() > 253
        || !valid(host, "_.:-")
        || !valid(user, "_.-")
        || user.eq_ignore_ascii_case("root")
        || user == "0"
        || (host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err())
    {
        return Err(bad());
    }
    let mut args: Vec<String> = OPTIONS
        .iter()
        .chain(AUTOMATED)
        .map(|s| s.to_string())
        .collect();
    let known = crate::state::home().join(".ssh/known_hosts");
    let known = known.to_str().ok_or_else(bad)?;
    if known
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '%' | '$' | '\\'))
    {
        return Err(bad());
    }
    args.push(format!("-oUserKnownHostsFile=\"{known}\""));
    if !port.is_empty() {
        let n = port.parse::<u16>().map_err(|_| bad())?;
        if n == 0 {
            return Err(bad());
        }
        args.push(format!("-oPort={n}"));
    }
    if !key.is_empty() {
        if !key.starts_with('/') || key.contains(['%', '$']) || key.chars().any(char::is_control) {
            return Err(bad());
        }
        args.extend([
            "-i".to_owned(),
            key.clone(),
            "-oIdentitiesOnly=yes".to_owned(),
        ]);
    }
    if !user.is_empty() {
        args.push(format!("-oUser={user}"));
    }
    args.push(host.clone());
    args.push(command.to_owned());
    Ok(args)
}

// Dry planner only. The caller retains authorization, audit and process limits.
pub fn remote_plan(fields: &[String]) -> io::Result<()> {
    print!("{}", transport(fields)?.join("\0"));
    Ok(())
}
pub fn transport(fields: &[String]) -> io::Result<Vec<String>> {
    let bad = || io::Error::other("Valeur incorrecte · plan distant");
    let [op, host, user, port, key, cid] = fields else {
        return Err(bad());
    };
    let mut args = plan(&[
        "probe".to_owned(),
        host.clone(),
        user.clone(),
        port.clone(),
        key.clone(),
    ])?;
    args.pop();
    args.pop();
    let sftp = matches!(op.as_str(), "sftp" | "batch");
    let interactive = matches!(op.as_str(), "ssh" | "sftp");
    if interactive || sftp {
        args.drain(OPTIONS.len()..OPTIONS.len() + AUTOMATED.len());
        if !interactive {
            args.extend(["-oBatchMode=yes", "-oRequestTTY=no", "-b", "-"].map(String::from));
        }
    }
    args.insert(
        0,
        if sftp {
            "/usr/bin/sftp".into()
        } else {
            "/usr/bin/ssh".into()
        },
    );
    args.push(if sftp && host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    });
    let action = match op.as_str() {
        "ssh" | "sftp" | "batch" if cid.is_empty() => None,
        "list" if cid.is_empty() => Some(
            "docker ps -a --no-trunc --format '{{.ID}}|{{.Names}}|{{.Status}}|{{.Image}}'"
                .to_owned(),
        ),
        "stats" | "top" | "logs" | "start" | "stop" | "restart"
            if cid.len() == 64 && cid.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) =>
        {
            Some(if op == "stats" {
                let health="docker inspect --type container --format 'État {{.State.Status}} · ports {{json .NetworkSettings.Ports}} · santé {{if .State.Health}}{{.State.Health.Status}}{{else}}non configurée{{end}}' ";
                let stats="docker stats --no-stream --format 'CPU {{.CPUPerc}} · RAM {{.MemUsage}} ({{.MemPerc}}) · réseau {{.NetIO}} · disque {{.BlockIO}} · PID {{.PIDs}}' ";
                format!("{health}{cid} && {stats}{cid}")
            } else if op == "top" {
                format!("docker top {cid} -eo pid,ppid,pcpu,rss,comm")
            } else if op == "logs" {
                format!("docker logs --tail 80 {cid} 2>&1")
            } else {
                format!("docker {op} {cid}")
            })
        }
        _ => return Err(bad()),
    };
    if let Some(cmd) = action {
        args.push(format!("test $(id -u) -ne 0 && docker info --format '{{{{json .SecurityOptions}}}}' | grep -Fq 'name=rootless' && {cmd}"));
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn docker_metrics() {
        let mut fields = ["stats", "demo", "user", "22", "", ""].map(String::from);
        assert!(transport(&fields).is_err());
        fields[5] = "a".repeat(64);
        let args = transport(&fields).unwrap();
        let cmd = args.last().unwrap();
        for part in [
            "name=rootless",
            "docker inspect --type container",
            "docker stats --no-stream",
            "{{.CPUPerc}}",
        ] {
            assert!(cmd.contains(part));
        }
        fields[5].push('x');
        assert!(transport(&fields).is_err());
    }
    #[test]
    fn docker_top() {
        let mut fields = ["top", "demo", "user", "22", "", ""].map(String::from);
        fields[5] = "a".repeat(64);
        let plan = transport(&fields).unwrap();
        let cmd = plan.last().unwrap();
        assert!(
            cmd.contains("name=rootless")
                && cmd.contains("docker top")
                && cmd.ends_with("pid,ppid,pcpu,rss,comm")
        );
        fields[5] = "bad".into();
        assert!(transport(&fields).is_err());
    }
    #[test]
    fn strict_across_transports() {
        for op in ["ssh", "sftp", "batch", "list"] {
            let args =
                transport(&[op, "demo", "user", "22", "/key", ""].map(String::from)).unwrap();
            for expected in [
                "-oStrictHostKeyChecking=yes",
                "-oForwardAgent=no",
                "-oUpdateHostKeys=no",
                "-oVerifyHostKeyDNS=no",
                "-oIdentitiesOnly=yes",
            ] {
                assert!(args.iter().any(|a| a == expected));
            }
            assert_eq!(
                args.iter()
                    .filter(|a| a.starts_with("-oStrictHostKeyChecking="))
                    .count(),
                1
            );
            assert_eq!(
                args.iter().any(|a| a == "-oBatchMode=yes"),
                matches!(op, "batch" | "list")
            );
            assert_eq!(args.iter().any(|a| a == "-b"), op == "batch");
        }
    }
    #[test]
    fn checks_ssh_paths() {
        use std::{
            fs,
            os::unix::{
                fs::{symlink, PermissionsExt},
                net::UnixListener,
            },
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let file = root.join("key");
        fs::write(&file, b"fixture").unwrap();
        for (mode, identity, hosts) in [
            (0o600, true, true),
            (0o644, false, true),
            (0o666, false, false),
        ] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(check_file(&file, true).is_ok(), identity);
            assert_eq!(check_file(&file, false).is_ok(), hosts);
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("link");
        symlink(&file, &link).unwrap();
        assert!(check_file(&link, true).is_err());
        fs::hard_link(&file, root.join("hard")).unwrap();
        assert!(check_file(&file, false).is_err());
        assert!(!agent_socket(&file));
        let sock = root.join("s");
        let _listener = UnixListener::bind(&sock).unwrap();
        assert!(agent_socket(&sock));
    }
    #[test]
    fn fixed_operations() {
        let mut fields = ["probe", "host", "user", "22", ""].map(String::from);
        let args = plan(&fields).unwrap();
        assert!(args.iter().any(|a| a == "-oStrictHostKeyChecking=yes"));
        fields[0] = "shell".into();
        assert!(plan(&fields).is_err());
        fields[0] = "inventory".into();
        fields[1] = "-host".into();
        assert!(plan(&fields).is_err());
    }
}
