use crate::{
    ask,
    local::{self, Process},
    support::*,
    term::*,
};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use crate::{audit, guard};
    #[derive(PartialEq)]
    pub(super) struct Identity {
        pid: i32,
        started: (u64, u64),
        executable: String,
    }
    fn read_identity(pid: i32) -> R<Identity> {
        require(
            pid > 1 && pid != std::process::id() as i32 && pid != unsafe { libc::getppid() },
            "Processus protégé",
        )?;
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        require(n == size, "Processus inaccessible")?;
        let info = unsafe { info.assume_init() };
        let uid = unsafe { libc::geteuid() };
        require(
            uid != 0
                && info.pbi_pid == pid as u32
                && [info.pbi_uid, info.pbi_ruid, info.pbi_svuid] == [uid; 3],
            "Seuls les processus de ton compte sont autorisés",
        )?;
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        require(n > 0 && n as usize <= buf.len(), "Exécutable indisponible")?;
        let executable = std::str::from_utf8(&buf[..n as usize])
            .map_err(|_| err("Chemin non UTF-8"))?
            .trim_end_matches('\0')
            .to_owned();
        require(
            executable.starts_with('/') && safe(&executable) == executable,
            "Exécutable protégé ou chemin non affichable",
        )?;
        Ok(Identity {
            pid,
            started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
            executable,
        })
    }
    fn protected(path: &str) -> bool {
        ["/System/", "/usr/libexec/", "/sbin/", "/usr/sbin/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
    }
    pub(super) fn identify(pid: i32) -> R<Identity> {
        let target = read_identity(pid)?;
        require(!protected(&target.executable), "Exécutable protégé")?;
        Ok(target)
    }
    fn target(f: &serde_json::Value) -> R<(i32, bool)> {
        let detail = crate::state::text(&f["detail"]);
        let network = f["title"] == "network";
        require(
            (f["level"] == "WARNING" && (network || f["title"] == "processes"))
                || (network && f["level"] == "REVIEW"),
            "Aucun processus associé",
        )?;
        let pid = detail
            .split_whitespace()
            .nth(usize::from(network))
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|n| *n > 1)
            .ok_or_else(|| err("PID absent du rapport"))?;
        Ok((pid, network))
    }
    fn verified(f: &serde_json::Value, at: &str) -> R<Identity> {
        let (pid, network) = target(f)?;
        let current = read_identity(pid)?;
        let stamp = at
            .parse::<jiff::Timestamp>()
            .map_err(|_| err("Date du rapport invalide"))?;
        require(
            (current.started.0 as i128) * 1_000_000 + current.started.1 as i128
                <= stamp.as_microsecond() as i128,
            "PID réutilisé depuis le rapport. Relance le contrôle.",
        )?;
        let evidence = crate::state::text(&f["detail"]);
        if network {
            let live = run(
                "/usr/sbin/lsof",
                &["-nP", "-a", "-p", &pid.to_string(), "-iTCP", "-sTCP:LISTEN"],
            )
            .map_err(|_| err("Écoute terminée ou inaccessible."))?;
            require(
                live.lines()
                    .skip(1)
                    .any(|s| safe(s).split_whitespace().eq(evidence.split_whitespace())),
                "L’écoute a changé. Relance le contrôle.",
            )?;
        } else {
            require(
                evidence.ends_with(&current.executable),
                "Le chemin a changé. Relance le contrôle.",
            )?;
        }
        Ok(current)
    }
    pub(crate) fn inspect(
        f: &serde_json::Value,
        at: &str,
        token: &str,
        confirm: &str,
    ) -> R<serde_json::Value> {
        let (pid, _) = target(f)?;
        let current = verified(f, at)?;
        let fingerprint = crate::state::digest(
            format!("{pid}:{:?}:{}", current.started, current.executable).as_bytes(),
        );
        if token.is_empty() && confirm.is_empty() {
            let fields = run(
                "/bin/ps",
                &[
                    "-p",
                    &pid.to_string(),
                    "-o",
                    "user=,ppid=,pcpu=,rss=,etime=",
                ],
            )?;
            require(read_identity(pid)? == current, "Le processus a changé")?;
            let locked = protected(&current.executable);
            let note = if locked {
                "\nProcessus système protégé · consultation uniquement."
            } else {
                ""
            };
            return Ok(
                serde_json::json!({"text":format!("{}\nCompte · PID parent · CPU (%) · RAM (Kio) · Durée\n{}{note}",current.executable,safe(fields.trim())),"token":(!locked).then_some(fingerprint),"pid":pid}),
            );
        }
        require(
            identify(pid)? == current
                && token == fingerprint
                && confirm == format!("ARRÊTER {pid}"),
            "Confirmation ou processus incorrect",
        )?;
        guard::unlock(
            crate::authorization::Operation::Process,
            &format!("Demander la fermeture de {} ({pid})", current.executable),
        )?;
        audit::logged(
            "process-term",
            serde_json::json!({"origin":"interactive","pid":pid,"name":current.executable.rsplit('/').next()}),
            || {
                require(
                    verified(f, at)? == current && identify(pid)? == current,
                    "Le processus a changé",
                )?;
                if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            },
        )?;
        Ok(
            serde_json::json!({"text":"SIGTERM envoyé. Relance l’analyse pour vérifier si l’écoute a cessé."}),
        )
    }
    pub(super) fn terminate(row: &Process) -> R {
        let pid = i32::try_from(row.pid).map_err(|_| err("PID invalide"))?;
        let target = identify(pid)?;
        require(
            target.executable.rsplit('/').next() == Some(row.name.as_str()),
            "Le processus a changé. Actualise la liste.",
        )?;
        ui_line!(
            "Demande de fermeture SIGTERM · {pid} · {}",
            target.executable
        );
        confirm(&format!("ARRÊTER {pid}"))?;
        guard::unlock(
            crate::authorization::Operation::Process,
            &format!("Demander la fermeture de {} ({pid})", row.name),
        )?;
        audit::logged(
            "process-term",
            serde_json::json!({"origin":"interactive","pid":pid,"name":row.name}),
            || {
                require(identify(pid)? == target, "Le processus a changé")?;
                if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            },
        )?;
        page("SIGTERM envoyé. Le processus peut encore être actif.")
    }
}
#[cfg(not(target_os = "macos"))]
fn terminate(_: &Process) -> R {
    Err(err("Fermeture réservée à macOS"))
}
#[cfg(target_os = "macos")]
use mac::terminate;

#[derive(Default)]
struct History(std::collections::VecDeque<(String, Vec<Process>)>);
impl History {
    fn push(&mut self, mut rows: Vec<Process>) {
        rows.truncate(4096);
        if self.0.len() == 30 {
            self.0.pop_front();
        }
        self.0
            .push_back((jiff::Zoned::now().strftime("%H:%M:%S").to_string(), rows));
    }
    fn report(&self, pid: u32) -> R<String> {
        let mut lines = Vec::new();
        for (at, rows) in &self.0 {
            if let Some(p) = rows.iter().find(|p| p.pid == pid) {
                lines.push(format!(
                    "{at} · CPU {:.1}% · RAM {:.1} Mio · {}",
                    p.cpu,
                    p.kib as f64 / 1024.,
                    safe(&p.name)
                ));
            }
        }
        require(!lines.is_empty(), "Aucun relevé pour ce PID")?;
        Ok(format!(
            "PID {pid} · session actuelle · un PID peut être réutilisé\n{}",
            lines.join("\n")
        ))
    }
}
pub fn open() -> R {
    let mut history = History::default();
    let mut memory = false;
    let mut query = String::new();
    let mut first = 0;
    let mut active = false;
    loop {
        history.push(local::snapshot(memory, "")?);
        let filter = query.to_lowercase();
        let mut rows: Vec<_> = history
            .0
            .back()
            .unwrap()
            .1
            .iter()
            .filter(|p| {
                filter.is_empty()
                    || p.name.to_lowercase().contains(&filter)
                    || p.pid.to_string() == filter
            })
            .collect();
        if active {
            rows.retain(|p| p.cpu > 0.0);
        }
        if first >= rows.len() {
            first = 0;
        }
        header("PROCESSUS // MAC");
        ui_line!(
            "{} résultats · tri {} · filtre {} · page {} · {}",
            rows.len(),
            if memory { "RAM" } else { "CPU" },
            safe(&query),
            first / 12 + 1,
            if active { "CPU > 0" } else { "tous" }
        );
        ui_line!("    PID     CPU %    RAM Mio   Exécutable");
        for row in rows.iter().skip(first).take(12) {
            ui_line!(
                "{:7} {:9.1} {:10.1}   {}",
                row.pid,
                row.cpu,
                row.kib as f64 / 1024.,
                safe(&row.name)
            );
        }
        match select(&entries(&[
            ("/", "Nom ou PID · vide pour réinitialiser"),
            ("t", "Basculer CPU / RAM"),
            ("f", "Filtrer les processus actifs"),
            ("n", "Suivant"),
            ("p", "Précédent"),
            ("r", "Actualiser"),
            ("h", "Historique CPU et RAM par PID · session"),
            ("x", "Demander la fermeture par PID"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "0" => return Ok(()),
            "/" => {
                query = ask("Nom ou PID")?;
                first = 0;
            }
            "t" => {
                memory = !memory;
                first = 0;
            }
            "f" => {
                active = !active;
                first = 0;
            }
            "n" if first + 12 < rows.len() => first += 12,
            "p" => first = first.saturating_sub(12),
            "h" => {
                if let Ok(pid) = ask("PID · Entrée pour annuler")?.parse() {
                    page(&history.report(pid).unwrap_or_else(|e| e.to_string()))?;
                }
            }
            "x" => {
                let pid = ask("PID affiché · Entrée pour annuler")?
                    .parse::<u32>()
                    .ok();
                if let Some(row) = rows
                    .iter()
                    .skip(first)
                    .take(12)
                    .find(|p| Some(p.pid) == pid)
                {
                    if let Err(e) = terminate(row) {
                        page(&e.to_string())?;
                    }
                }
            }
            _ => {}
        }
    }
}
#[cfg(all(test, target_os = "macos"))]
mod tests {
    #[test]
    fn protected_processes() {
        for pid in [-1, 0, 1, std::process::id() as i32, unsafe {
            libc::getppid()
        }] {
            assert!(super::mac::identify(pid).is_err());
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use mac::inspect;

#[cfg(test)]
mod history_tests {
    use super::*;
    #[test]
    fn bounded_samples() {
        let mut h = History::default();
        for i in 0..31 {
            h.push(vec![Process {
                pid: i,
                cpu: 1.,
                kib: 1024,
                name: "test".into(),
            }]);
        }
        assert!(h.report(0).is_err());
        assert!(h.report(30).unwrap().contains("RAM 1.0 Mio"));
    }
}
