macro_rules! ui_line {
    ($($arg:tt)*) => { crate::cockpit::shell::line(format_args!($($arg)*)) }
}
mod adaptive;
mod admin;
mod audit;
mod authorization;
mod batch;
mod bundled;
mod cockpit;
mod comparison;
mod dashboard;
mod desktop;
mod diagnostics;
mod doctor;
mod execution;
mod explorer;
mod files;
mod fleet;
mod guard;
mod health;
mod inspection;
mod journal;
mod live;
mod local;
mod local_backup;
mod network;
mod notices;
mod preferences;
mod processes;
mod queue;
mod remote;
mod scheduler;
mod script_run;
mod search;
mod security;
mod sftp;
mod signature;
mod ssh;
mod state;
mod support;
mod tasks;
mod term;
mod transfers;
mod vault;
mod work;
use std::io::{self, BufRead, Read, Write};
mod update;

const LIMIT: u64 = 1024 * 1024;
type Result<T> = io::Result<T>;

fn ask(text: &str) -> Result<String> {
    if desktop::active() {
        return desktop::input("input", text, &[]);
    }
    if cockpit::shell::active() {
        return cockpit::shell::input(text);
    }
    print!("\x1b[36m{} › \x1b[0m", term::safe(text));
    io::stdout().flush()?;
    let mut line = String::new();
    let mut input = io::stdin().lock();
    let size = (&mut input).take(4097).read_line(&mut line)?;
    if size > 4096 {
        if !line.ends_with('\n') {
            input.skip_until(b'\n')?;
        }
        return Err(support::err("Saisie trop longue"));
    }
    if size == 0 {
        return Ok("0".to_string());
    }
    Ok(line.trim().to_owned())
}

fn show_pages(text: &str) -> Result<()> {
    display_pages(text, false)
}
fn display_pages(text: &str, review: bool) -> Result<()> {
    if desktop::active() {
        desktop::line(text);
        return if review {
            support::require(
                desktop::input("review", "Confirmer après lecture", &[])?.is_empty(),
                "Annulé",
            )
        } else {
            term::pause()
        };
    }
    let finish = || {
        if review {
            support::require(
                ask("Entrée pour poursuivre · 0 pour annuler")?.is_empty(),
                "Annulé",
            )
        } else {
            term::pause()
        }
    };
    if cockpit::shell::active() {
        ui_line!("{text}");
        return finish();
    }
    for (i, line) in text.lines().enumerate() {
        if i > 0 && i % 18 == 0 && ask("Entrée pour continuer · 0 pour revenir")? == "0" {
            return support::require(!review, "Annulé");
        }
        println!("{}", line);
    }
    finish()
}

fn needs_terminal(words: &[&str]) -> bool {
    matches!(
        words,
        ["--health"
            | "--infrastructure"
            | "--protection"
            | "--settings"
            | "--search"
            | "--explorer"
            | "--maintenance"
            | "--diagnostics"
            | "--compare-copies"
            | "--journal"
            | "--notifications"
            | "--backups"
            | "--metrics"
            | "--process-manager"
            | "--schedule"]
    )
}
fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    support::require(
        state::home().is_absolute(),
        "HOME doit être un chemin absolu",
    )?;
    #[cfg(target_os = "macos")]
    {
        let home = state::home();
        let executable = std::env::current_exe()?;
        if executable == scheduler::installed()
            || executable == home.join("Applications/Eclipse.app/Contents/MacOS/eclipse-engine")
        {
            scheduler::deployment_ready(&home.join(".local/share/eclipse-native"))?;
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--version") {
        println!("Eclipse {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("--remote-plan") {
        return ssh::remote_plan(&args[1..]);
    }
    if args.len() == 1 {
        match args[0].as_str() {
            "--verify-audit" | "--history" => {
                println!("{}", audit::report(args[0] == "--history")?);
                return Ok(());
            }
            "--offline" | "--offline-alerts" => {
                println!("{}", state::offline(args[0] == "--offline-alerts")?);
                return Ok(());
            }
            _ => {}
        }
    }
    #[cfg(target_os = "macos")]
    if args.is_empty() || args == ["--gui"] {
        use std::io::IsTerminal;
        let home = state::home();
        let app = home.join("Applications/Eclipse.app");
        let installed = home.join(".local/share/eclipse-native/bin/eclipse");
        let automatic = io::stdin().is_terminal()
            && io::stdout().is_terminal()
            && std::env::var_os("ECLIPSE_LINE_INPUT").is_none()
            && std::env::current_exe().is_ok_and(|p| p == installed)
            && app.join("Contents/MacOS/Eclipse").is_file();
        if automatic || args == ["--gui"] {
            scheduler::verify_pair()?;
            return support::require(
                std::process::Command::new("/usr/bin/open")
                    .arg(app)
                    .status()?
                    .success(),
                "Ouverture impossible. Utilise eclipse --tui.",
            );
        }
    }
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let _session = if needs_terminal(&words) {
        cockpit::shell::enter()?
    } else {
        None
    };
    match words.as_slice() {
        ["--update", f, s] => return update::apply(f.as_ref(), s.as_ref()),
        ["--verify-release", f, s, k] => {
            return update::verify(f.as_ref(), s.as_ref(), k.as_ref()).map(drop)
        }
        ["--help"] => {
            print!("{}", include_str!("help.txt"));
            return Ok(());
        }
        ["--scan"] | ["security", "scan"] | ["security", "scan", "--json"] => {
            println!("{}", security::scan(false)?);
            return Ok(());
        }
        ["--scan", "--deep"] => {
            println!("{}", security::scan(true)?);
            return Ok(());
        }
        ["--run-due", "--dry-run"] | ["automation", "run-due", "--dry-run"] => {
            println!("{}", tasks::preview_due()?);
            return Ok(());
        }
        ["--run-due"] | ["automation", "run-due"] => {
            println!("{}", tasks::run_jobs(None)?);
            return Ok(());
        }
        ["--snapshot-test"] => {
            println!(
                "{}",
                audit::logged("snapshot-test", serde_json::json!({}), files::snapshot_test)?
            );
            return Ok(());
        }
        ["--seal-stdin", dst] => {
            return local_backup::seal(
                io::stdin().lock(),
                &support::path(dst)?,
                &guard::local_key(true)?,
            )
        }
        ["--seal-file", src, dst] => {
            return local_backup::convert(&support::path(src)?, &support::path(dst)?)
        }
        ["--verify-local", src] => {
            return local_backup::open(&support::path(src)?, None, &guard::local_key(false)?)
        }
        ["--local-kit"] => return vault::kit(true, true).map(drop),
        [op @ ("--open-local" | "--open-local-kit"), src, dst] => {
            return local_backup::export(
                &support::path(src)?,
                &support::path(dst)?,
                *op == "--open-local-kit",
            )
        }
        ["--snapshot"] => {
            println!(
                "{}",
                audit::logged("snapshot", serde_json::json!({}), files::snapshot)?
            );
            return Ok(());
        }
        ["scripts", "list"] => {
            for n in tasks::names()? {
                println!("{}", term::safe(&n));
            }
            return Ok(());
        }
        ["scripts", "run", n, rest @ ..] => {
            return support::page(&tasks::script(n, &args[3..], !rest.contains(&"--dry-run"))?)
        }
        ["infra", "dashboard"] => {
            println!(
                "{}",
                fleet::render(&fleet::parse(&network::fleet(None)?)?, false)
            );
            return Ok(());
        }
        ["infra", op, n] => return admin::named(n, op),
        ["status"] => {
            print!("{}", local::system()?);
            return Ok(());
        }
        ["doctor"] => {
            println!("{}", doctor::report());
            return Ok(());
        }
        ["--protect-results"] => return execution::protect_legacy(),
        ["--recover-audit"] => return audit::recover(),
        ["--tui"] => return admin::today(),
        ["--desktop", op] => return desktop::run(op, None),
        ["--desktop", op, tag] => return desktop::run(op, Some(tag)),
        ["--desktop-console", op, tag] => return desktop::console(op, tag),
        ["--inspect", rest @ ..] => return inspection::dispatch(rest),
        ["--adaptive"] => return adaptive::dispatch(),
        ["--monitor-tick"] => return adaptive::tick(),
        ["--security-center"] => {
            println!("{}", adaptive::summary()?);
            return Ok(());
        }
        ["--signature-section", section] => return signature::partial(section),
        ["--signature"] => return signature::overview(),
        ["--signature-theme", theme] => {
            return preferences::change(|s| s.theme = theme.to_string())
        }
        ["--infrastructure"] => return admin::action("infra"),
        ["--protection"] => return admin::action("security"),
        ["--health"] => return health::open(),
        ["--support-report"] => return health::export_current(),
        ["--settings"] => return preferences::open(),
        ["--search"] => return search::open(),
        ["--touch-id-check"] => {
            return guard::unlock(crate::authorization::Operation::Check, "Vérifier Touch ID")
        }
        ["--restore-test"] => {
            println!(
                "{}",
                audit::logged("restore-test", serde_json::json!({}), vault::restore_test)?
            );
            return Ok(());
        }
        ["--explorer"] => return explorer::open(),
        ["--maintenance"] => return admin::maintenance(),
        ["--diagnostics"] => return security::diagnostics(),
        ["--compare-copies"] => return comparison::open(&files::recovery()),
        ["--journal"] => return journal::open(),
        ["--queue"] => return queue::open(),
        ["--live"] => return live::open(),
        ["--notifications"] => return notices::open(),
        ["--backups"] => return admin::backup_center(),
        ["--metrics"] => return dashboard::open(),
        ["--process-manager"] => return processes::open(),
        ["--schedule"] => return scheduler::menu(),
        ["--scheduled-tick"] => return scheduler::tick(),
        ["--schedule-preview"] => {
            io::stdout().write_all(&scheduler::manifest()?)?;
            return Ok(());
        }
        ["ui"] => return admin::today(),
        _ => {}
    }
    if args.is_empty() || (args.len() == 1 && args[0] == "--today") {
        return admin::today();
    }
    let hub = args.len() == 1 && args[0] == "--hub";
    let local_only = args.len() == 1 && args[0] == "--local";
    if let Some(mode) = args.first().filter(|_| !local_only && !hub) {
        match mode.as_str() {
            "--system" => {
                print!("{}", local::system()?);
                return Ok(());
            }
            "--processes" => {
                print!("{}", local::top(false, "")?);
                return Ok(());
            }
            "--memory" => {
                print!("{}", local::top(true, "")?);
                return Ok(());
            }
            "--caches" => {
                print!("{}", local::caches()?);
                return Ok(());
            }
            "--security" => {
                print!("{}", local::security());
                return Ok(());
            }
            "--plan-v1" => {
                print!("{}", ssh::plan(&args[1..])?.join("\0"));
                return Ok(());
            }
            "--check-fleet" => {
                let mut input = String::new();
                io::stdin()
                    .lock()
                    .take(LIMIT + 1)
                    .read_to_string(&mut input)?;
                if input.len() as u64 > LIMIT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Entrée trop volumineuse",
                    ));
                }
                return fleet::check(&input);
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "Mode inconnu")),
        }
    }
    let mut table: Option<Vec<fleet::Row>> = None;
    let mut alerts = false;
    loop {
        print!(
            "\x1b[2J\x1b[H\x1b[1;36m ECLIPSE 2.1 RC3 // CENTRE DE CONTRÔLE   ·   By Aegon\x1b[0m\n\n"
        );
        if let Some(rows) = &table {
            println!("{}", fleet::render(rows, alerts));
        }
        println!(" \x1b[36mLOCAL  /  RUST\x1b[0m");
        println!(" [1] Ressources   [2] CPU   [3] Mémoire   [4] Caches   [5] Sécurité");
        if !local_only {
            println!("\n \x1b[36mINFRASTRUCTURE  /  RUST\x1b[0m");
            println!(
                " [o] Vue hors ligne   [r] Actualiser   [a] Alertes uniquement: {}   [v] Inventaire",
                alerts
            );
            println!(" [d] Volumes         [h] Vérifier le journal  [i] Administration");
        }
        println!(" [0] Quitter");
        let choice = ask("Choix")?;
        let result = match choice.as_str() {
            "0" => break,
            "1" => local::system().and_then(|s| show_pages(&s)),
            "2" | "3" => {
                let query = ask("Nom ou PID · Entrée pour les 20 premiers")?;
                local::top(choice == "3", &query).and_then(|s| show_pages(&s))
            }
            "4" => local::caches().and_then(|s| show_pages(&s)),
            "5" => show_pages(&local::security()),
            _ if local_only => continue,
            "a" => {
                alerts = !alerts;
                continue;
            }
            "r" => {
                table = None;
                network::fleet(None)
                    .and_then(|text| fleet::parse(&text))
                    .map(|rows| table = Some(rows))
            }
            "v" | "d" => {
                let name = ask("Nom du profil")?;
                if name.starts_with('-') || name.is_empty() {
                    continue;
                }
                admin::named(
                    &name,
                    if choice == "v" {
                        "inventory"
                    } else {
                        "volumes"
                    },
                )
            }
            "o" => state::offline(alerts).and_then(|s| show_pages(&s)),
            "h" => audit::report(false).and_then(|s| show_pages(&s)),
            "i" => {
                table = None;
                admin::today()
            }
            _ => continue,
        };
        if let Err(e) = result {
            eprintln!("{}", e);
            ask("Entrée")?;
        }
    }
    Ok(())
}
