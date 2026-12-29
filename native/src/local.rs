//! Read-only local tools. Never collect full process arguments or environments.
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn invalid(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_owned())
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn run(exe: &str, args: &[&str]) -> io::Result<String> {
    let mut command = Command::new(exe);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .args(args);
    crate::support::capture(command, &[], 8)
}

#[derive(Debug)]
pub(crate) struct Process {
    pub(crate) pid: u32,
    pub(crate) cpu: f64,
    pub(crate) kib: u64,
    pub(crate) name: String,
}

fn processes(data: &str, memory: bool, query: &str) -> Vec<Process> {
    let query = query.to_lowercase();
    let mut rows: Vec<Process> = data
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let pid: u32 = parts.next()?.parse().ok()?;
            let cpu: f64 = parts.next()?.parse().ok()?;
            let kib: u64 = parts.next()?.parse().ok()?;
            if !cpu.is_finite() || cpu < 0.0 {
                return None;
            }
            let raw = parts.collect::<Vec<_>>().join(" ");
            let name = clean(raw.rsplit('/').next()?);
            if name.is_empty()
                || (!name.to_lowercase().contains(&query) && pid.to_string() != query)
            {
                return None;
            }
            Some(Process {
                pid,
                cpu,
                kib,
                name,
            })
        })
        .collect();
    rows.sort_unstable_by(|a, b| {
        let order = if memory {
            b.kib.cmp(&a.kib)
        } else {
            b.cpu.total_cmp(&a.cpu)
        };
        order.then_with(|| a.pid.cmp(&b.pid))
    });
    rows
}

pub fn snapshot(memory: bool, query: &str) -> io::Result<Vec<Process>> {
    let data = run("/bin/ps", &["-A", "-o", "pid=,pcpu=,rss=,comm="])?;
    Ok(processes(&data, memory, query))
}
pub fn top(memory: bool, query: &str) -> io::Result<String> {
    let rows = snapshot(memory, query)?;
    let mut text = format!(
        " {} processus correspondants · 20 premiers par {}\n\n     PID     CPU %    RSS MiB  EXECUTABLE\n",
        rows.len(),
        if memory { "RSS" } else { "CPU" }
    );
    for p in rows.iter().take(20) {
        writeln!(
            text,
            " {:7} {:9.1} {:10.1}  {}",
            p.pid,
            p.cpu,
            p.kib as f64 / 1024.0,
            p.name.chars().take(48).collect::<String>()
        )
        .unwrap();
    }
    Ok(text)
}

fn one(exe: &str, args: &[&str]) -> String {
    run(exe, args)
        .ok()
        .and_then(|s| s.lines().next().map(clean))
        .unwrap_or_else(|| "unavailable".into())
}

fn metrics(vm: &str) -> Option<String> {
    let page: u64 = vm
        .lines()
        .next()?
        .split("page size of ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let mut text = String::new();
    for label in [
        "Pages free",
        "Pages active",
        "Pages inactive",
        "Pages wired down",
        "Pages occupied by compressor",
    ] {
        let Some(raw) = vm.lines().find_map(|s| {
            s.split_once(':')
                .filter(|(k, _)| *k == label)
                .map(|(_, x)| x)
        }) else {
            continue;
        };
        let Ok(value) = raw.trim().trim_end_matches('.').parse::<u64>() else {
            continue;
        };
        writeln!(
            text,
            " {:30} {:9.1} MiB",
            label,
            value as f64 * page as f64 / 1048576.0
        )
        .unwrap();
    }
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub fn system() -> io::Result<String> {
    system_report(false)
}
pub fn measure() -> io::Result<String> {
    system_report(true)
}
pub fn poll_metrics() -> io::Result<()> {
    let mem = one("/usr/sbin/sysctl", &["-n", "hw.memsize"]);
    let cores = one("/usr/sbin/sysctl", &["-n", "hw.logicalcpu"]);
    let vm = run("/usr/bin/vm_stat", &[]).unwrap_or_default();
    let home = crate::state::home();
    let disk = run(
        "/bin/df",
        &["-Pk", home.to_str().ok_or_else(|| invalid("Invalid HOME"))?],
    )?;
    metrics_report(&vm, &mem, &cores, &disk, true).map(|_| ())
}
fn system_report(record: bool) -> io::Result<String> {
    let mem = one("/usr/sbin/sysctl", &["-n", "hw.memsize"]);
    let cores = one("/usr/sbin/sysctl", &["-n", "hw.logicalcpu"]);
    let ram = mem
        .parse::<u64>()
        .map(|n| format!("{:.1} GiB", n as f64 / 1073741824.0))
        .unwrap_or_else(|_| "unavailable".into());
    let vm = run("/usr/bin/vm_stat", &[]).unwrap_or_default();
    let pages = metrics(&vm).unwrap_or_else(|| " Statistiques mémoire indisponibles\n".into());
    let mut s = format!(
        " macOS {}   ·   {}   ·   {} processeurs logiques\n RAM {}\n {}\n\n{}\n Swap {}\n",
        one("/usr/bin/sw_vers", &["-productVersion"]),
        one("/usr/bin/uname", &["-m"]),
        cores,
        ram,
        one("/usr/bin/uptime", &[]),
        pages,
        one("/usr/sbin/sysctl", &["-n", "vm.swapusage"])
    );
    let home = std::env::var_os("HOME").ok_or_else(|| invalid("HOME unavailable"))?;
    if !Path::new(&home).is_absolute() {
        return Err(invalid("HOME doit être un chemin absolu"));
    }
    let disk = run(
        "/bin/df",
        &["-Pk", home.to_str().ok_or_else(|| invalid("Invalid HOME"))?],
    )?;
    s.push_str(&metrics_report(&vm, &mem, &cores, &disk, record)?);
    if let Some(line) = disk.lines().nth(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() >= 5 {
            if let Ok(kib) = fields[3].parse::<u64>() {
                writeln!(
                    s,
                    " Volume personnel · {} utilisés · {:.1} Gio libres",
                    clean(fields[4]),
                    kib as f64 / 1048576.0
                )
                .unwrap();
            }
        }
    }
    Ok(s)
}

pub fn security() -> String {
    let mut s = String::from(" macOS · état local uniquement\n\n");
    for (name, exe, args) in [
        ("FileVault", "/usr/bin/fdesetup", &["status"][..]),
        ("SIP", "/usr/bin/csrutil", &["status"][..]),
        ("Gatekeeper", "/usr/sbin/spctl", &["--status"][..]),
        (
            "Firewall",
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"][..],
        ),
    ] {
        writeln!(s, " {:13} {}", name, one(exe, args)).unwrap();
    }
    s
}

struct Scan {
    seen: HashSet<(u64, u64)>,
    deadline: Instant,
    remaining: usize,
    partial: bool,
    dev: u64,
}
impl Scan {
    fn stop(&mut self) -> bool {
        if self.remaining == 0 || Instant::now() >= self.deadline {
            self.partial = true;
            true
        } else {
            false
        }
    }
    fn measure(&mut self, path: &Path, depth: usize) -> u64 {
        if self.stop() {
            return 0;
        }
        self.remaining -= 1;
        let Ok(m) = fs::symlink_metadata(path) else {
            self.partial = true;
            return 0;
        };
        if m.file_type().is_symlink() || m.dev() != self.dev {
            return 0;
        }
        if m.is_file() {
            return if self.seen.insert((m.dev(), m.ino())) {
                m.blocks().saturating_mul(512)
            } else {
                0
            };
        }
        if !m.is_dir() {
            return 0;
        }
        if depth >= 32 {
            self.partial = true;
            return 0;
        }
        let Ok(items) = fs::read_dir(path) else {
            self.partial = true;
            return 0;
        };
        let mut bytes = 0u64;
        for entry in items {
            if self.stop() {
                break;
            }
            if let Ok(e) = entry {
                bytes = bytes.saturating_add(self.measure(&e.path(), depth + 1));
            } else {
                self.partial = true;
            }
        }
        bytes
    }
}

pub fn caches() -> io::Result<String> {
    let home = std::env::var_os("HOME").ok_or_else(|| invalid("HOME unavailable"))?;
    let root = Path::new(&home).canonicalize()?.join("Library/Caches");
    if root.canonicalize()? != root {
        return Err(invalid("Emplacement de cache inattendu"));
    }
    let mut scan = Scan {
        seen: HashSet::new(),
        deadline: Instant::now() + Duration::from_secs(8),
        remaining: 100_000,
        partial: false,
        dev: root.metadata()?.dev(),
    };
    let mut totals = Vec::new();
    let mut total = 0u64;
    let mut candidates = 0u64;
    let available = fs2::available_space(&root)?;
    for item in fs::read_dir(root)? {
        if scan.stop() {
            break;
        }
        let Ok(entry) = item else {
            scan.partial = true;
            continue;
        };
        let bytes = scan.measure(&entry.path(), 0);
        total = total.saturating_add(bytes);
        if bytes > 0 && entry.file_type().is_ok_and(|t| t.is_dir()) {
            candidates = candidates.saturating_add(bytes);
            totals.push((bytes, clean(&entry.file_name().to_string_lossy())));
            if totals.len() > 40 {
                totals.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
                totals.truncate(20);
            }
        }
    }
    totals.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    let mut s = format!(
        " ~/Library/Caches · estimation en Mio · lecture seule{}\n\n",
        if scan.partial { " · PARTIAL" } else { "" }
    );
    writeln!(
        s,
        " Espace disponible · {:.1} Gio",
        available as f64 / 1073741824.
    )
    .unwrap();
    writeln!(
        s,
        " Caches mesurés · {:.1} Mio · dossiers potentiellement récupérables · {:.1} Mio",
        total as f64 / 1048576.,
        candidates as f64 / 1048576.
    )
    .unwrap();
    if let Some((bytes, name)) = totals.first() {
        writeln!(
            s,
            " Examiner en priorité {} ({:.1} Mio), après fermeture de l’application.",
            crate::term::safe(name),
            *bytes as f64 / 1048576.
        )
        .unwrap();
        s.push_str(" Le déplacement à la corbeille ne libère pas immédiatement cet espace.\n");
    } else {
        s.push_str(" Aucun dossier de cache non vide mesuré.\n");
    }
    if scan.partial {
        s.push_str(" Mesure partielle · certains dossiers n’ont pas été comptés.\n");
    }
    for (n, name) in totals.iter().take(20) {
        writeln!(
            s,
            " {:10.1}  {}",
            *n as f64 / 1048576.0,
            name.chars().take(54).collect::<String>()
        )
        .unwrap();
    }
    Ok(s)
}

pub fn hostname() -> String {
    use std::sync::OnceLock;
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| one("/bin/hostname", &[])).clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_pages() {
        let data =
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages active: 64.\n";
        assert!(metrics(data).unwrap().contains("1.0 MiB"));
        assert!(metrics("unknown").is_none());
    }
    #[test]
    fn process_rows() {
        let data = "12 10.5 500 /bin/Worker A\n13 40.1 40 /bin/B\n14 NaN 12 ignored";
        assert_eq!(processes(data, false, "")[0].pid, 13);
        assert_eq!(processes(data, true, "")[0].pid, 12);
        assert_eq!(processes(data, true, "worker")[0].name, "Worker A");
        assert_eq!(processes(data, true, "13").len(), 1);
    }
    #[test]
    fn labels() {
        assert_eq!(clean("a\u{1b}b\nc"), "a?b?c");
    }
    #[test]
    fn scan_limits() {
        let mut scan = Scan {
            seen: HashSet::new(),
            deadline: Instant::now() + Duration::from_secs(3),
            remaining: 0,
            partial: false,
            dev: 0,
        };
        assert_eq!(scan.measure(Path::new("/"), 0), 0);
        assert!(scan.partial);
    }
}

fn active_ram(vm: &str, total: u64) -> Option<f64> {
    let bytes = vm
        .lines()
        .next()?
        .split_once("page size of ")?
        .1
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    let mut used = 0u64;
    for name in [
        "Pages active",
        "Pages wired down",
        "Pages occupied by compressor",
    ] {
        let pages = vm
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(k, _)| *k == name)?
            .1
            .trim()
            .trim_end_matches('.')
            .parse::<u64>()
            .ok()?;
        used = used.checked_add(pages)?;
    }
    let v = used.checked_mul(bytes)? as f64 * 100.0 / total as f64;
    (0.0..=100.0).contains(&v).then_some(v)
}
pub(crate) fn desktop_metrics() -> [Option<f64>; 3] {
    let mem = one("/usr/sbin/sysctl", &["-n", "hw.memsize"]);
    let cores = one("/usr/sbin/sysctl", &["-n", "hw.logicalcpu"]);
    let vm = run("/usr/bin/vm_stat", &[]).unwrap_or_default();
    let disk =
        run("/bin/df", &["-Pk", &crate::state::home().to_string_lossy()]).unwrap_or_default();
    estimates(&vm, &mem, &cores, &disk)
}

fn estimates(vm: &str, mem: &str, cores: &str, disk: &str) -> [Option<f64>; 3] {
    let cpu = cores.parse::<u32>().ok().filter(|x| *x > 0).and_then(|n| {
        let raw = run("/bin/ps", &["-axo", "pcpu="]).ok()?;
        let data = raw
            .split_whitespace()
            .map(str::parse::<f64>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if data.is_empty() {
            None
        } else {
            Some((data.iter().sum::<f64>() / n as f64).clamp(0.0, 100.0))
        }
    });
    let ram = mem.parse().ok().and_then(|total| active_ram(vm, total));
    let disk = disk
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().nth(4))
        .and_then(|s| s.strip_suffix('%'))
        .and_then(|s| s.parse::<f64>().ok());
    [cpu, ram, disk]
}

fn metrics_report(
    vm: &str,
    mem: &str,
    cores: &str,
    disk: &str,
    record: bool,
) -> io::Result<String> {
    let cfg = crate::vault::policy()?;
    let [cpu, ram, disk] = estimates(vm, mem, cores, disk);
    if record {
        crate::dashboard::sample(
            "mac",
            &serde_json::json!({"cpu":cpu,"ram":ram,"disk":disk}),
            &cfg,
            false,
        )?;
    }
    let mut line = String::from(" Estimations ·");
    for (name, p) in [("cpu", cpu), ("ram", ram), ("disk", disk)] {
        let flag = p.is_some_and(|v| v >= cfg[name].as_f64().unwrap_or(100.0));
        line.push_str(&format!(
            " {} {}{}",
            name.to_uppercase(),
            p.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "—".into()),
            if flag { " !" } else { "" }
        ));
    }
    Ok(line + "\n")
}
#[cfg(test)]
mod estimates {
    #[test]
    fn usage() {
        let vm="VM (page size of 4096 bytes)\nPages active: 3.\nPages wired down: 1.\nPages occupied by compressor: 1.";
        assert_eq!(super::active_ram(vm, 40960), Some(50.0));
        assert!(super::active_ram(vm, 0).is_none());
    }
}
