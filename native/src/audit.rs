use crate::{state::ascii_string, term::safe};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Erreur d’intégrité ou de format du journal",
    )
}

fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o022 != 0
    {
        return Err(invalid());
    }
    Ok(file)
}
pub(crate) fn key_file(path: &Path) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let f = crate::support::regular_input(path)?;
    let m = f.metadata()?;
    if m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() != 32
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Clé du journal non privée ou invalide",
        ));
    }
    let mut key = zeroize::Zeroizing::new(Vec::with_capacity(33));
    f.take(33).read_to_end(&mut key)?;
    if key.len() != 32 {
        return Err(invalid());
    }
    Ok(key)
}
fn load(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    let mut data = Vec::new();
    file.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(invalid());
    }
    Ok(data)
}

fn quoted(s: &str, out: &mut String) {
    if s.bytes()
        .all(|c| matches!(c, 32..=126) && c != b'"' && c != 92)
    {
        out.push('"');
        out.push_str(s);
        out.push('"');
    } else {
        out.push_str(&ascii_string(s));
    }
}
fn encode(v: &Value, sorted: bool) -> String {
    let mut out = String::new();
    append(v, sorted, &mut out);
    out
}
fn append(v: &Value, sorted: bool, out: &mut String) {
    match v {
        Value::String(s) => quoted(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                append(x, sorted, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            let mut field = |i: usize, (k, x): (&String, &Value)| {
                if i > 0 {
                    out.push_str(", ")
                }
                quoted(k, out);
                out.push_str(": ");
                append(x, sorted, out);
            };
            if sorted {
                let mut fields: Vec<_> = m.iter().collect();
                fields.sort_unstable_by(|a, b| a.0.cmp(b.0));
                for (i, pair) in fields.into_iter().enumerate() {
                    field(i, pair)
                }
            } else {
                for (i, pair) in m.iter().enumerate() {
                    field(i, pair)
                }
            }
            out.push('}');
        }
        Value::Number(n) if n.is_f64() => {
            let s = n.to_string();
            if let Some((base, power)) = s.split_once('e') {
                if let Ok(exp) = power.parse::<i32>() {
                    out.push_str(&format!("{base}e{exp:+03}"));
                    return;
                }
            }
            out.push_str(&s)
        }
        _ => out.push_str(&v.to_string()),
    }
}

fn tag(text: &str) -> io::Result<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(invalid());
    }
    let mut bytes = [0; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(bytes)
}

mod privacy;
pub(crate) fn outcome<T>(result: &io::Result<T>) -> &'static str {
    match result {
        Ok(_) => "success",
        Err(e) if e.kind() == io::ErrorKind::Interrupted => "cancelled",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "denied",
        Err(_) => "error",
    }
}

fn public_context(details: &Value) -> Vec<String> {
    [
        ("operation", "Opération protégée"),
        ("scope", "Référence locale"),
        ("operation_id", "Opération"),
        ("profile", "Profil"),
        ("name", "Nom"),
        ("job", "Tâche"),
        ("pid", "PID"),
        ("container", "Conteneur"),
        ("action", "Action"),
        ("deep", "Analyse approfondie"),
        ("origin", "Origine"),
        ("count", "Nombre"),
        ("mode", "Mode"),
        ("started", "Début"),
        ("finished", "Fin"),
        ("duration_ms", "Durée (ms)"),
        ("exit", "Code de sortie"),
        ("archive", "Conservation"),
        ("reason", "Motif"),
    ]
    .iter()
    .filter_map(|(key, label)| {
        let value = match &details[*key] {
            Value::String(s) => safe(s),
            Value::Number(n) => n.to_string(),
            Value::Bool(v) => {
                if *v {
                    "Oui".into()
                } else {
                    "Non".into()
                }
            }
            _ => return None,
        };
        Some(format!("{label} · {value}"))
    })
    .collect()
}
fn check(
    line: &[u8],
    key: &[u8],
    previous: &str,
    history: bool,
    scratch: &mut String,
) -> io::Result<(String, Entry)> {
    if line.len() >= 65536 {
        return Err(invalid());
    }
    let mut row: Value = serde_json::from_slice(line).map_err(|_| invalid())?;
    scratch.clear();
    append(&row, false, scratch);
    if row["prev"].as_str() != Some(previous) || scratch.as_bytes() != line {
        return Err(invalid());
    }
    let signature = row
        .as_object_mut()
        .ok_or_else(invalid)?
        .remove("mac")
        .ok_or_else(invalid)?;
    let hex = signature.as_str().ok_or_else(invalid)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| invalid())?;
    scratch.clear();
    append(&row, true, scratch);
    mac.update(scratch.as_bytes());
    mac.verify_slice(&tag(hex)?).map_err(|_| invalid())?;
    if !history {
        return Ok((hex.to_owned(), Entry::default()));
    }
    let field = |k: &str| row[k].as_str().unwrap_or("-");
    let status = match row["success"].as_bool() {
        Some(true) if field("event").ends_with("-begin") => "début",
        Some(true) => "ok",
        Some(false) if row["details"]["outcome"] == "denied" => "refusé",
        Some(false) if row["details"]["outcome"] == "cancelled" => "annulé",
        Some(false) => "échec",
        None => "-",
    };
    let summary = safe(&format!(
        "{} · {} · {} · {}",
        field("timestamp"),
        field("event"),
        status,
        row["details"]["profile"]
            .as_str()
            .or_else(|| row["details"]["name"].as_str())
            .or_else(|| row["details"]["job"].as_str())
            .or_else(|| row["details"]["scope"].as_str())
            .unwrap_or("-")
    ));
    Ok((
        hex.to_owned(),
        Entry {
            summary,
            at: safe(field("timestamp")),
            event: safe(field("event")),
            output: row["details"]["output"]
                .as_str()
                .filter(|s| crate::execution::valid_id(s))
                .map(str::to_owned),
            context: {
                let mut lines = public_context(&row["details"]);
                if matches!(status, "refusé" | "annulé") {
                    lines.push(format!("Résultat · {status}"));
                }
                lines
            },
            success: if field("event").ends_with("-begin") {
                None
            } else {
                row["success"].as_bool()
            },
            revision: row["details"]["revision"].as_str().map(str::to_owned),
            outcome: row["details"]["outcome"].as_str().map(str::to_owned),
            user_action: matches!(
                row["details"]["origin"].as_str(),
                Some("interactive" | "gui" | "owner")
            ),
        },
    ))
}

fn verify(
    dir: &Path,
    limit: usize,
    include: &dyn Fn(&Entry) -> bool,
) -> io::Result<(usize, VecDeque<Entry>)> {
    let lock: File = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("audit.jsonl.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(invalid());
    }
    fs2::FileExt::try_lock_shared(&lock)?;
    verify_locked(dir, limit, include)
}
fn verify_locked(
    dir: &Path,
    limit: usize,
    include: &dyn Fn(&Entry) -> bool,
) -> io::Result<(usize, VecDeque<Entry>)> {
    let head = load(&dir.join("audit.head"), 64)?;
    verify_chain(dir, limit, include, &head)
}
fn verify_chain(
    dir: &Path,
    limit: usize,
    include: &dyn Fn(&Entry) -> bool,
    head: &[u8],
) -> io::Result<(usize, VecDeque<Entry>)> {
    let key = key_file(&dir.join("audit.key"))?;
    if key.len() != 32 {
        return Err(invalid());
    }
    let mut prev =
        String::from_utf8(load(&dir.join("audit.anchor"), 64)?).map_err(|_| invalid())?;
    tag(&prev)?;
    let mut scratch = String::new();
    let mut count = 0;
    let mut recent = VecDeque::new();
    for suffix in [".4", ".3", ".2", ".1", ""] {
        let file = match open_regular(&dir.join(format!("audit.jsonl{suffix}"))) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut size = 0;
        loop {
            line.clear();
            let n = (&mut reader).take(65537).read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            size += n;
            if size > 1048576 || line.pop() != Some(b'\n') {
                return Err(invalid());
            }
            let (next, summary) = check(&line, &key, &prev, limit > 0, &mut scratch)?;
            prev = next;
            count += 1;
            if limit > 0 && include(&summary) {
                if recent.len() == limit {
                    recent.pop_back();
                }
                recent.push_front(summary);
            }
        }
        if size == 0 {
            return Err(invalid());
        }
    }
    if head != prev.as_bytes() {
        return Err(invalid());
    }
    Ok((count, recent))
}

#[derive(Default)]
pub struct Entry {
    pub summary: String,
    pub at: String,
    pub event: String,
    pub context: Vec<String>,
    pub output: Option<String>,
    pub success: Option<bool>,
    pub user_action: bool,
    pub revision: Option<String>,
    pub outcome: Option<String>,
}
pub fn entries(limit: usize) -> io::Result<(usize, VecDeque<Entry>)> {
    matching(limit, |_| true)
}
pub fn matching(
    limit: usize,
    include: impl Fn(&Entry) -> bool,
) -> io::Result<(usize, VecDeque<Entry>)> {
    let home = std::env::var_os("HOME").ok_or_else(invalid)?;
    let dir = Path::new(&home).join(".local/state/eclipse");
    if !dir.is_absolute() {
        return Err(invalid());
    }
    let (count, recent) = verify(&dir, limit, &include).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => io::Error::new(e.kind(), "Fichiers du journal local absents"),
        io::ErrorKind::WouldBlock => io::Error::new(e.kind(), "Journal occupé, réessayer bientôt"),
        _ => e,
    })?;
    Ok((count, recent))
}
pub fn report(history: bool) -> io::Result<String> {
    let (count, recent) = entries(if history { 200 } else { 0 })?;
    let mut text = format!("Audit verified · {count} events");
    if history {
        for line in recent {
            text.push('\n');
            text.push_str(&line.summary);
        }
    }
    Ok(text)
}

fn dir() -> std::path::PathBuf {
    crate::state::home().join(".local/state/eclipse")
}
static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn copy_segment(copy: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let _writer = WRITER.lock().map_err(|_| invalid())?;
    let _guard = crate::support::lock(&dir().join("audit.jsonl"))?;
    copy()
}
pub fn record(event: &str, success: bool, details: Value) -> io::Result<()> {
    use crate::support::{lock, now, require, write};
    use std::{fs, io::Write};
    let _writer = WRITER.lock().map_err(|_| invalid())?;
    let d = dir();
    let log = d.join("audit.jsonl");
    let _guard = lock(&log)?;
    let kp = d.join("audit.key");
    let hp = d.join("audit.head");
    let ap = d.join("audit.anchor");
    if !kp.try_exists()? && !hp.try_exists()? && !ap.try_exists()? && !log.try_exists()? {
        for n in 1..5 {
            require(
                !d.join(format!("audit.jsonl.{n}")).try_exists()?,
                "Journal incomplet",
            )?;
        }
        let mut key = zeroize::Zeroizing::new([0; 32]);
        openssl::rand::rand_bytes(&mut *key)?;
        write(&kp, &*key)?;
        write(&hp, &[b'0'; 64])?;
        write(&ap, &[b'0'; 64])?;
    }
    verify_locked(&d, 0, &|_| true)?;
    let prev = String::from_utf8(load(&hp, 64)?).map_err(|_| invalid())?;
    let key = key_file(&kp)?;
    let details = privacy::minimize(&key, event, success, &details)?;
    let mut row = serde_json::json!({"timestamp":now(),"user":"local","event":event,"success":success,"details":details,"prev":prev});
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| invalid())?;
    mac.update(encode(&row, true).as_bytes());
    let sig = format!("{:x}", mac.finalize().into_bytes());
    row["mac"] = Value::String(sig.clone());
    let data = encode(&row, false) + "\n";
    require(data.len() <= 65536, "Événement trop volumineux")?;
    if log.try_exists()? && log.metadata()?.len() + data.len() as u64 > 1048576 {
        let last = d.join("audit.jsonl.4");
        if last.try_exists()? {
            let bytes = load(&last, 1048576)?;
            let end = bytes
                .rsplit(|x| *x == 10)
                .find(|s| !s.is_empty())
                .ok_or_else(invalid)?;
            let v: Value = serde_json::from_slice(end)?;
            write(&ap, v["mac"].as_str().ok_or_else(invalid)?.as_bytes())?;
        }
        for i in (1..=4).rev() {
            let src = if i == 1 {
                log.clone()
            } else {
                d.join(format!("audit.jsonl.{}", i - 1))
            };
            if src.try_exists()? {
                fs::rename(src, d.join(format!("audit.jsonl.{i}")))?;
            }
        }
    }
    let pending = d.join("audit.pending");
    write(&pending, data.as_bytes())?;
    File::open(&d)?.sync_all()?;
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(log)?;
    let m = f.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o022 == 0,
        "Journal non privé ou lié",
    )?;
    f.write_all(data.as_bytes())?;
    f.sync_all()?;
    write(&hp, sig.as_bytes())?;
    File::open(&d)?.sync_all()?;
    let _ = fs::remove_file(pending);
    Ok(())
}

fn finalize(d: &Path) -> io::Result<std::path::PathBuf> {
    use crate::support::{require, write};
    let pending = d.join("audit.pending");
    let line = load(&pending, 65536)?;
    let raw = line.strip_suffix(b"\n").ok_or_else(invalid)?;
    let active = load(&d.join("audit.jsonl"), 1048576)?;
    require(
        active.ends_with(&line),
        "Écriture incomplète ou différente · journal laissé intact",
    )?;
    let head = d.join("audit.head");
    let previous = String::from_utf8(load(&head, 64)?).map_err(|_| invalid())?;
    tag(&previous)?;
    let key = key_file(&d.join("audit.key"))?;
    let (candidate, _) = check(raw, &key, &previous, false, &mut String::new())?;
    verify_chain(d, 0, &|_| true, candidate.as_bytes())?;
    let backup = tempfile::Builder::new().prefix("recovery-").tempdir_in(d)?;
    write(&backup.path().join("audit.head"), previous.as_bytes())?;
    write(&backup.path().join("audit.pending"), &line)?;
    File::open(backup.path())?.sync_all()?;
    let saved = backup.keep();
    File::open(d)?.sync_all()?;
    write(&head, candidate.as_bytes())?;
    File::open(d)?.sync_all()?;
    verify_locked(d, 0, &|_| true)?;
    std::fs::remove_file(pending)?;
    Ok(saved)
}
pub fn recover() -> io::Result<()> {
    use crate::support::{confirm, lock};
    let d = dir();
    if !d.join("audit.pending").try_exists()? {
        println!("Aucune écriture en attente. Aucun changement.");
        return Ok(());
    }
    println!("Finaliser uniquement la dernière écriture complète et vérifiée. Aucune action ne sera rejouée.");
    confirm("RECOVER")?;
    let _writer = WRITER.lock().map_err(|_| invalid())?;
    let _guard = lock(&d.join("audit.jsonl"))?;
    if verify_locked(&d, 0, &|_| true).is_ok() {
        println!("Journal déjà cohérent. Aucun changement.");
        return Ok(());
    }
    let backup = finalize(&d)?;
    println!(
        "Journal vérifié et finalisé · sauvegarde {}",
        safe(&backup.display().to_string())
    );
    Ok(())
}
pub fn logged<T>(event: &str, details: Value, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    record(&format!("{event}-begin"), true, details.clone())?;
    let res = f();
    let mut details = details;
    if details.is_object() {
        details["outcome"] = Value::from(outcome(&res));
    }
    record(event, res.is_ok(), details).map_err(|_| {
        io::Error::other("Échec de journalisation finale. Vérifier l’état avant de réessayer")
    })?;
    res
}

pub fn interactive<T>(event: &str, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    logged(event, serde_json::json!({"origin":"interactive"}), action)
}

#[cfg(test)]
#[test]
fn desktop_context_omits_private_fields() {
    let data = serde_json::json!({"origin":"interactive","profile":"demo","password":"private","key":"private","args":["private"],"name":{"key":"private"}});
    let out = public_context(&data);
    assert_eq!(out, vec!["Profil · demo", "Origine · interactive"]);
}
