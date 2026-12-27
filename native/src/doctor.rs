//! Check the exact paths used by the native tools without running them.
use crate::{audit, state, tasks, term::safe};
use std::{fmt::Write, os::unix::fs::PermissionsExt, path::Path};

const TOOLS: &[(&str, &str)] = &[
    ("/bin/ps", "Processus"),
    ("/bin/df", "Disque"),
    ("/usr/bin/tar", "Archives"),
    ("/usr/bin/ssh", "OpenSSH"),
    ("/usr/bin/sftp", "Transferts"),
    ("/usr/bin/ssh-keygen", "Signatures"),
    ("/bin/bash", "Scripts"),
    ("/bin/zsh", "Scripts macOS"),
    ("/usr/bin/osascript", "Notifications"),
    ("/usr/bin/open", "Ouverture de fichiers"),
    ("/bin/launchctl", "Planification"),
    ("/usr/bin/vm_stat", "Mémoire"),
    ("/usr/sbin/sysctl", "Ressources"),
    ("/usr/sbin/system_profiler", "Matériel"),
    ("/sbin/ifconfig", "Interfaces"),
    ("/usr/bin/sw_vers", "Version macOS"),
    ("/usr/bin/uptime", "Activité"),
    ("/usr/bin/uname", "Architecture"),
    ("/bin/hostname", "Nom du Mac"),
    ("/usr/bin/fdesetup", "FileVault"),
    ("/usr/bin/csrutil", "Intégrité système"),
    ("/usr/sbin/spctl", "Gatekeeper"),
    (
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        "Pare-feu",
    ),
    ("/usr/sbin/lsof", "Fichiers ouverts"),
    ("/usr/sbin/softwareupdate", "Mises à jour"),
    ("/usr/sbin/systemsetup", "Réglages système"),
];
fn status(path: &Path) -> &'static str {
    match path.metadata() {
        Ok(m) if m.is_file() && m.permissions().mode() & 0o111 != 0 => "Présent",
        Ok(_) => "Non exécutable",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "Absent",
        Err(_) => "Inaccessible",
    }
}
pub fn missing() -> usize {
    TOOLS
        .iter()
        .filter(|(p, _)| status(Path::new(p)) != "Présent")
        .count()
}
pub fn report() -> String {
    let mut out = format!(
        "Eclipse {} · {} · {}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    for (name, result) in [
        ("Profils", state::read_profiles(false).map(|p| p.len())),
        ("Scripts", tasks::names().map(|s| s.len())),
    ] {
        writeln!(
            out,
            "{name} · {}",
            result
                .map(|n| n.to_string())
                .unwrap_or_else(|e| safe(&e.to_string()))
        )
        .unwrap();
    }
    writeln!(
        out,
        "{}\nDépendances · fichiers et droits d’exécution",
        audit::report(false).unwrap_or_else(|e| safe(&e.to_string()))
    )
    .unwrap();
    let mut checks: Vec<_> = TOOLS
        .iter()
        .map(|(p, feature)| (status(Path::new(p)), p, feature))
        .collect();
    checks.sort_by_key(|(s, _, _)| *s == "Présent");
    for (s, p, feature) in checks {
        writeln!(out, "{s} · {feature} · {p}").unwrap();
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("tool");
        assert_eq!(status(&p), "Absent");
        std::fs::write(&p, b"").unwrap();
        assert_eq!(status(&p), "Non exécutable");
    }
}
