use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
pub type R<T = ()> = io::Result<T>;
pub fn err(s: &str) -> io::Error {
    io::Error::other(s.to_owned())
}
pub fn require(ok: bool, s: &str) -> R {
    if ok {
        Ok(())
    } else {
        Err(err(s))
    }
}
pub fn now() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%S.%6f+00:00")
        .to_string()
}
pub fn path(s: &str) -> R<PathBuf> {
    let p = if let Some(v) = s.strip_prefix("~/") {
        require(!v.starts_with('/'), "Chemin relatif attendu après ~/")?;
        crate::state::home().join(v)
    } else {
        PathBuf::from(s)
    };
    require(
        p.is_absolute()
            && !s.chars().any(char::is_control)
            && !p
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        "Utiliser un chemin absolu ou ~/",
    )?;
    Ok(p)
}
/// Open once and validate the actual descriptor. Do not wait on a FIFO.
pub fn regular_input(path: &Path) -> R<File> {
    let before = path.symlink_metadata()?;
    require(before.is_file(), "Fichier ordinaire requis")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let opened = file.metadata()?;
    require(
        opened.is_file() && before.dev() == opened.dev() && before.ino() == opened.ino(),
        "Le fichier a changé pendant l’ouverture",
    )?;
    Ok(file)
}

pub fn private(dir: &Path) -> R {
    require(dir.is_absolute(), "Chemin absolu requis")?;
    if !dir.try_exists()? {
        let parent = dir
            .parent()
            .ok_or_else(|| err("Valeur incorrecte · parent"))?;
        if !parent.exists() {
            private(parent)?;
        }
        require(parent.canonicalize()? == parent, "Dossier parent lié")?;
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(dir) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
    }
    let m = dir.symlink_metadata()?;
    require(
        m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o022 == 0
            && dir.canonicalize()? == dir,
        "Dossier non fiable ou lien symbolique",
    )
}
pub fn lock(p: &Path) -> R<File> {
    private(p.parent().ok_or_else(|| err("Dossier parent absent"))?)?;
    let mut s = p.as_os_str().to_os_string();
    s.push(".lock");
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(s)?;
    let m = f.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o022 == 0,
        "Valeur incorrecte · verrou",
    )?;
    fs2::FileExt::try_lock_exclusive(&f)?;
    Ok(f)
}
pub fn write(p: &Path, data: &[u8]) -> R {
    let parent = p.parent().ok_or_else(|| err("Dossier parent absent"))?;
    private(parent)?;
    require(!p.is_symlink(), "Lien inattendu")?;
    let mut t = tempfile::NamedTempFile::new_in(parent)?;
    t.write_all(data)?;
    t.as_file().sync_all()?;
    t.persist(p).map_err(|e| e.error)?;
    Ok(())
}
pub fn export_private(prefix: &str, suffix: &str, emit: impl FnOnce(&mut File) -> R) -> R<PathBuf> {
    let dir = crate::state::app().join("exports");
    private(&dir)?;
    let mut out = tempfile::Builder::new()
        .prefix(prefix)
        .suffix(suffix)
        .tempfile_in(dir)?;
    emit(out.as_file_mut())?;
    out.as_file().sync_all()?;
    Ok(out.keep().map_err(|e| e.error)?.1)
}
pub fn save(p: &Path, v: &Value) -> R {
    write(p, &serde_json::to_vec_pretty(v)?)
}
pub fn load(p: &Path, default: Value) -> R<Value> {
    match crate::state::json(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(default),
        other => other,
    }
}
pub fn confirm(label: &str) -> R {
    if crate::ask(&format!("Saisir {label} pour confirmer"))? != label {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Annulé"));
    }
    Ok(())
}
pub fn page(s: &str) -> R {
    crate::show_pages(
        &s.lines()
            .take(5000)
            .map(crate::term::safe)
            .collect::<Vec<_>>()
            .join("\n"),
    )
}
pub fn stream(c: Command, input: &[u8], seconds: u64, sink: impl FnMut(&[u8]) -> R) -> R {
    stream_status(c, input, seconds, sink, &mut None, false)
}
pub fn stream_script(
    c: Command,
    seconds: u64,
    sink: impl FnMut(&[u8]) -> R,
    code: &mut Option<i32>,
) -> R {
    stream_status(c, &[], seconds, sink, code, true)
}


#[cfg(target_os = "macos")]
fn script_finished(pid: u32) -> R<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    Ok(info.si_pid == pid as i32)
}

fn stream_status(
    mut c: Command,
    input: &[u8],
    seconds: u64,
    mut sink: impl FnMut(&[u8]) -> R,
    code: &mut Option<i32>,
    script: bool,
) -> R {
    require(input.len() <= 4096, "Request too large")?;
    let mut child = c
        .process_group(0)
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut reaped = false;
    let result = (|| -> R {
        if let Some(mut f) = child.stdin.take() {
            f.write_all(input)?
        }
        let mut output = child.stdout.take().ok_or_else(|| err("Missing pipe"))?;
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let (recycle, pool) = std::sync::mpsc::sync_channel(3);
        std::thread::spawn(move || loop {
            let mut buf = pool.try_recv().unwrap_or_else(|_| vec![0; 65536]);
            match output.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok((buf, n))).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                    break;
                }
            }
        });
        loop {
            require(
                Instant::now() < deadline,
                "Délai dépassé. Vérifier l’état avant de réessayer",
            )?;
            crate::work::check()?;
            let wait = crate::work::wait_time(deadline.saturating_duration_since(Instant::now()));
            match rx.recv_timeout(if script {
                wait.min(Duration::from_millis(250))
            } else {
                wait
            }) {
                Ok(b) => {
                    let (buf, n) = b?;
                    sink(&buf[..n])?;
                    let _ = recycle.try_send(buf);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    #[cfg(target_os = "macos")]
                    if script && script_finished(child.id())? {
                        unsafe {
                            libc::kill(-(child.id() as i32), libc::SIGKILL);
                        }
                    }
                }
            }
        }
        loop {
            crate::work::check()?;
            #[cfg(target_os = "macos")]
            if script {
                require(Instant::now() < deadline, "Délai de commande dépassé")?;
                if !script_finished(child.id())? {
                    std::thread::sleep(Duration::from_millis(15));
                    continue;
                }
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
            }
            if let Some(s) = child.try_wait()? {
                reaped = true;
                *code = s.code();
                return require(s.success(), &format!("Échec de la commande ({s})"));
            }
            require(Instant::now() < deadline, "Délai de commande dépassé")?;
            std::thread::sleep(Duration::from_millis(15))
        }
    })();
    if result.is_err() && !reaped {
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    }
    result
}
pub fn capture(c: Command, input: &[u8], secs: u64) -> R<String> {
    let mut data = Vec::new();
    stream(c, input, secs, |b| {
        require(
            data.len() + b.len() <= crate::LIMIT as usize,
            "La sortie dépasse 1 Mio",
        )?;
        data.extend_from_slice(b);
        Ok(())
    })?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}
pub fn run(exe: &str, args: &[&str]) -> R<String> {
    let mut c = Command::new(exe);
    c.args(args);
    capture(c, &[], 15)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regular_inputs_and_locks() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let d = temp.path().canonicalize().unwrap();
        let p = d.join("test");
        fs::write(&p, b"test").unwrap();
        assert!(regular_input(&p).is_ok());
        symlink(&p, d.join("alias")).unwrap();
        assert!(regular_input(&d.join("alias")).is_err());
        assert!(regular_input(&d).is_err());
        fs::hard_link(&p, d.join("test.lock")).unwrap();
        assert!(lock(&p).is_err());
        symlink(&d, d.join("redirect")).unwrap();
        assert!(private(&d.join("redirect/new")).is_err());
        assert!(!d.join("new").exists());
    }
    #[test]
    fn compatible_timestamp() {
        let value = now();
        assert_eq!(value.len(), 32);
        assert!(value.ends_with("+00:00"));
        assert!(crate::state::age(&serde_json::json!(value)).is_some());
        assert!(crate::state::age(&serde_json::json!("2025-01-01T10:00:00+00:00")).is_some());
    }
    #[test]
    fn capture_limit() {
        let mut c = Command::new("/usr/bin/head");
        c.args(["-c", "1048577", "/dev/zero"]);
        assert!(capture(c, &[], 5)
            .unwrap_err()
            .to_string()
            .contains("1 Mio"));
    }
    #[test]
    fn timeout_with_inherited_output() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("late");
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg(r#"(sleep 2; printf late > "$1") & exit 0"#)
            .arg("test")
            .arg(&marker);
        assert!(capture(c, &[], 1).is_err());
        std::thread::sleep(Duration::from_millis(1300));
        assert!(!marker.exists());
    }
    #[test]
    fn cancel_child() {
        let mut c = Command::new("/bin/sleep");
        c.arg("8");
        let t = Instant::now();
        assert!(capture(c, &[], 1).is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
    }
    #[test]
    fn private_write() {
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().canonicalize().unwrap();
        let p = d.join("a");
        write(&p, b"first").unwrap();
        let link = d.join("b");
        symlink(&p, &link).unwrap();
        assert!(write(&link, b"overwrite").is_err());
        assert_eq!(fs::read(p).unwrap(), b"first");
    }
}
