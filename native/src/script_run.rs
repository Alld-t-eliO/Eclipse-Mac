use crate::{state, support::*};
use std::{
    io::Write,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::Path,
    process::Command,
};

const PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin";

pub fn interpreter(file: &str) -> R<&'static str> {
    Ok(match Path::new(file).extension().and_then(|v| v.to_str()) {
        Some("py") => "/usr/bin/python3",
        Some("sh" | "bash") => "/bin/bash",
        Some("zsh") => "/bin/zsh",
        Some("js") => [
            "/usr/bin/node",
            "/opt/homebrew/bin/node",
            "/usr/local/bin/node",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| err("Node.js indisponible"))?,
        _ => return Err(err("Interpréteur non pris en charge")),
    })
}

fn isolated(program: &str, root: &Path) -> R<Command> {
    require(
        cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").is_file(),
        "Isolation macOS indisponible · script importé refusé",
    )?;
    let (runtime, exe) = match program {
        "/usr/bin/python3" => (
            "python",
            [
                "/Library/Developer/CommandLineTools/usr/bin/python3",
                "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
            ]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .ok_or_else(|| {
                err("Python isolé indisponible · outils de développement Apple requis")
            })?,
        ),
        "/bin/bash" | "/bin/zsh" => ("shell", program),
        "/opt/homebrew/bin/node" | "/usr/local/bin/node" | "/usr/bin/node" => ("node", program),
        _ => return Err(err("Interpréteur non autorisé")),
    };
    let mut work = std::ffi::OsString::from("WORK=");
    work.push(root);
    let mut c = Command::new("/usr/bin/sandbox-exec");
    c.arg("-D")
        .arg(work)
        .arg("-D")
        .arg(format!("RUNTIME={runtime}"))
        .arg("-p")
        .arg(include_str!("import.sb"))
        .arg(exe)
        .current_dir(root);
    if runtime == "node" {
        c.arg("--openssl-config=/dev/null")
            .arg("--max-old-space-size=256");
    }
    Ok(c)
}

fn command(file: &str, root: &Path, imported: bool) -> R<Command> {
    let program = interpreter(file)?;
    let mut c = if imported {
        isolated(program, root)?
    } else {
        Command::new(program)
    };
    let home = if imported {
        root.to_owned()
    } else {
        state::home()
    };
    c.env_clear()
        .env("HOME", home)
        .env("TMPDIR", root)
        .env("LANG", "en_US.UTF-8")
        .env("PATH", if imported { "/usr/bin:/bin" } else { PATH });
    if !imported {
        c.env("ECLIPSE_BIN", std::env::current_exe()?);
    }
    match program {
        "/usr/bin/python3" => {
            c.arg("-I").arg("-u");
        }
        "/bin/zsh" => {
            c.arg("-f");
        }
        _ => {}
    }
    let mut limits = Vec::new();
    for (resource, cap) in [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_NOFILE, 256),
        (libc::RLIMIT_CPU, 300),
        (libc::RLIMIT_FSIZE, 32 * 1024 * 1024),
    ] {
        if !imported && !matches!(resource, libc::RLIMIT_CORE | libc::RLIMIT_CPU) {
            continue;
        }
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        limit.rlim_max = limit.rlim_max.min(cap);
        limit.rlim_cur = limit.rlim_cur.min(limit.rlim_max);
        limits.push((resource, limit));
    }
    unsafe {
        c.pre_exec(move || {
            libc::umask(0o077);
            for (resource, limit) in &limits {
                if libc::setrlimit(*resource, limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(c)
}

#[cfg(test)]
fn execute(file: &str, body: &[u8], args: &[String], imported: bool, trial: bool) -> R<String> {
    execute_traced(file, body, args, imported, trial, None)
}
pub fn execute_traced(
    file: &str,
    body: &[u8],
    args: &[String],
    imported: bool,
    trial: bool,
    trace: Option<&mut crate::execution::Trace>,
) -> R<String> {
    require(
        Path::new(file).file_name() == Some(file.as_ref()) && !file.starts_with('-'),
        "Nom de script invalide",
    )?;
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix("eclipse-run-")
        .tempdir()?;
    let root = temp.path().canonicalize()?;
    private(&root)?;
    let exe = root.join(file);
    {
        let mut f = crate::files::fresh(&exe)?;
        f.write_all(body)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o400))?;
    }
    let mut cmd = command(file, &root, imported)?;
    cmd.arg(exe);
    for a in args {
        if !trial || !matches!(a.as_str(), "--apply" | "--yes" | "--dry-run") {
            cmd.arg(a);
        }
    }
    if trial {
        cmd.arg("--dry-run");
    }
    let result = if let Some(trace) = trace {
        unsafe {
            cmd.pre_exec(|| {
                if libc::dup2(libc::STDOUT_FILENO, libc::STDERR_FILENO) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut code = None;
        let result = stream_script(cmd, 300, |chunk| trace.push(chunk), &mut code);
        trace.code = code;
        result.map(|_| String::from_utf8_lossy(&trace.bytes).into_owned())
    } else {
        let mut data = Vec::new();
        stream_script(
            cmd,
            300,
            |chunk| {
                require(
                    data.len() + chunk.len() <= crate::LIMIT as usize,
                    "La sortie dépasse 1 Mio",
                )?;
                data.extend_from_slice(chunk);
                Ok(())
            },
            &mut None,
        )
        .map(|_| String::from_utf8_lossy(&data).into_owned())
    };
    temp.close()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn refuses_unsupported_isolation() {
        assert!(command("test.sh", Path::new("/test"), true).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn script_group_reaped_after_exit() {
        for (code, redirect) in [(0, ">/dev/null"), (1, ">/dev/null"), (0, "")] {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                &format!("/bin/sleep 8 {redirect} 2>&1 & echo $!; exit {code}"),
            ]);
            let mut pid = Vec::new();
            let mut status = None;
            let result = stream_script(
                command,
                2,
                |data| {
                    pid.extend_from_slice(data);
                    Ok(())
                },
                &mut status,
            );
            assert_eq!(status, Some(code));
            assert_eq!(result.is_ok(), code == 0);
            let pid: i32 = String::from_utf8(pid).unwrap().trim().parse().unwrap();
            assert!(pid > 1);
            let gone = || {
                (unsafe { libc::kill(pid, 0) }) == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            };
            for _ in 0..100 {
                if gone() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert!(gone());
        }
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn import_limits() {
        let limits = execute(
            "limits.sh",
            b"ulimit -t; ulimit -n; ulimit -f; ulimit -c",
            &[],
            true,
            false,
        )
        .unwrap();
        let values = limits
            .lines()
            .map(|x| x.parse::<usize>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 4);
        assert!(values[0] <= 300 && values[1] <= 256 && values[2] <= 65536 && values[3] == 0);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn restricted_environment() {
        let cmd = command("test.sh", Path::new("/test"), true).unwrap();
        let keys: Vec<_> = cmd.get_envs().map(|(k, _)| k.to_str().unwrap()).collect();
        assert_eq!(keys, ["HOME", "LANG", "PATH", "TMPDIR"]);
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/test")));
        assert!(command("builtin.sh", Path::new("/test"), false)
            .unwrap()
            .get_current_dir()
            .is_none());
        assert_eq!(cmd.get_program(), "/usr/bin/sandbox-exec");
        assert!(isolated("/bin/other", Path::new("/test")).is_err());
        let py = command("test.py", Path::new("/test"), false).unwrap();
        assert_eq!(py.get_args().next().unwrap(), "-I");
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn confines_imports_and_descendants() {
        let outside = tempfile::tempdir().unwrap();
        let data = outside.path().join("outside");
        std::fs::write(&data, b"fixture").unwrap();
        let args = [data.to_string_lossy().into_owned()];
        let body = br#"set -eu
echo local > inside
test "$(cat inside)" = local
if cat "$1"; then exit 11; fi
if /bin/sh -c 'echo changed > "$1"' child "$1"; then exit 12; fi
ln -s "$1" link
if cat link; then exit 13; fi
echo confined
"#;
        for file in ["check.sh", "check.zsh"] {
            for trial in [true, false] {
                assert_eq!(
                    execute(file, body, &args, true, trial).unwrap(),
                    "confined\n"
                );
            }
        }
        assert_eq!(std::fs::read(data).unwrap(), b"fixture");
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn isolated_runtimes() {
        if command("check.py", Path::new("/test"), true).is_ok() {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let args = [listener.local_addr().unwrap().port().to_string()];
            let body = br#"import socket, pathlib, sys
pathlib.Path("local").write_text("ok")
try:
    with socket.socket() as test:
        test.bind(("127.0.0.1",0))
except PermissionError:
    print("blocked")
try:
    with socket.create_connection(("127.0.0.1",int(sys.argv[1])),timeout=1):
        raise RuntimeError("unexpected network access")
except PermissionError:
    print("outbound blocked")
"#;
            assert_eq!(
                execute("check.py", body, &args, true, false).unwrap(),
                "blocked\noutbound blocked\n"
            );
        }
        if interpreter("check.js").is_ok() {
            assert_eq!(
                execute("check.js", b"console.log('ok')", &[], true, false).unwrap(),
                "ok\n"
            );
        }
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn separate_trial_and_run() {
        let body = br#"set -eu
test "$HOME" = "$PWD"
test "$TMPDIR" = "$PWD"
test ! -e marker
test "$(ulimit -c)" = 0
test "$(ulimit -n)" -le 256
test "$(ulimit -t)" -le 300
touch marker
echo "$PWD"
echo "$*"
"#;
        let args = ["--yes", "--apply", "name"].map(String::from);
        let a = execute("test.sh", body, &args, true, true).unwrap();
        let b = execute("test.sh", body, &args, true, false).unwrap();
        assert!(a.ends_with("name --dry-run\n"));
        assert!(b.ends_with("--yes --apply name\n"));
        let first = a.lines().next().unwrap();
        let second = b.lines().next().unwrap();
        assert_ne!(first, second);
        assert!(!Path::new(first).exists() && !Path::new(second).exists());
        assert!(execute("../test.sh", body, &args, true, true).is_err());
    }
}

#[cfg(test)]
#[test]
fn captures_exit_and_diagnostics_without_altering_sandbox() {
    for code in [0, 7] {
        let mut trace = crate::execution::Trace::default();
        let body = format!("echo first; echo diagnostic >&2; exit {code}");
        let result = execute_traced(
            "demo.sh",
            body.as_bytes(),
            &[],
            cfg!(target_os = "macos"),
            false,
            Some(&mut trace),
        );
        assert_eq!(trace.code, Some(code));
        assert_eq!(trace.bytes, b"first\ndiagnostic\n");
        assert_eq!(result.is_ok(), code == 0);
    }
}
