//! Run receipts. The audit chain contains metadata and a digest, never the program's output.
use crate::{audit, desktop, guard, state, support::*, term::safe};
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};
use zeroize::Zeroizing;

const MAX_REPORT: usize = 256 * 1024;
const KEEP: usize = 100;
const DOMAIN: &[u8] = b"Eclipse execution v1";
fn folder() -> PathBuf {
    state::home().join(".local/state/eclipse/results")
}
const V2: &[u8] = b"Eclipse.Output.2";
fn check_dir(dir: &Path) -> R {
    private(dir)?;
    require(
        dir.metadata()?.mode() & 0o077 == 0,
        "Dossier de résultats non privé",
    )
}
fn private_bytes(file: &Path) -> R<Vec<u8>> {
    let f = regular_input(file)?;
    let m = f.metadata()?;
    require(
        m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && m.nlink() == 1
            && m.len() <= 1024 * 1024,
        "Fichier de résultat non privé ou invalide",
    )?;
    let mut data = Vec::new();
    f.take(1024 * 1024 + 1).read_to_end(&mut data)?;
    require(data.len() as u64 == m.len(), "Fichier de résultat modifié")?;
    Ok(data)
}
fn archive(dir: &Path, body: &str) -> R<String> {
    let interactive =
        crate::desktop::active() || std::io::IsTerminal::is_terminal(&std::io::stdin());
    archive_using(dir, body, |first| {
        guard::result_key(false, first, None, interactive)
    })
}
fn archive_using(
    dir: &Path,
    body: &str,
    load: impl FnOnce(bool) -> R<Zeroizing<Vec<u8>>>,
) -> R<String> {
    check_dir(dir)?;
    let _lock = lock(&dir.join("archive"))?;
    let marker = dir.join("key-v2.id");
    require(!marker.is_symlink(), "Empreinte de clé liée")?;
    let first = !marker.try_exists()?;
    if first {
        // Never silently initialize a replacement key after loss of the pin.
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|s| s == "sealed") {
                require(
                    !private_bytes(&path)?.starts_with(V2),
                    "Empreinte de clé absente. Résultats conservés",
                )?;
            }
        }
    }
    let secret = load(first)?;
    require(secret.len() == 32, "Clé de résultat incompatible")?;
    let fingerprint = state::digest(&secret);
    if first {
        write(&marker, fingerprint.as_bytes())?;
        fs::File::open(dir)?.sync_all()?;
    }
    require(
        private_bytes(&marker)? == fingerprint.as_bytes(),
        "Clé du Trousseau différente",
    )?;
    archive_with(dir, body, &secret)
}
fn archive_with(dir: &Path, body: &str, secret: &[u8]) -> R<String> {
    let mut nonce = [0u8; 12];
    rand_bytes(&mut nonce)?;
    let mut tag = [0u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        secret,
        Some(&nonce),
        V2,
        body.as_bytes(),
        &mut tag,
    )?;
    let bytes = [V2, nonce.as_slice(), &tag, &ciphertext].concat();
    let id = state::digest(&bytes);
    let dest = dir.join(format!("{id}.sealed"));
    write(&dest, &bytes)?;
    fs::File::open(dir)?.sync_all()?;
    require(private_bytes(&dest)? == bytes, "Résultat non vérifié")?;
    let mut paths = Vec::new();
    for p in fs::read_dir(dir)?.flatten() {
        let path = p.path();
        if path.extension().is_some_and(|s| s == "sealed")
            && path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(valid_id)
            && p.file_type().is_ok_and(|t| t.is_file())
        {
            if let Ok(date) = p.metadata().and_then(|m| m.modified()) {
                paths.push((date, path));
            }
        }
    }
    paths.sort_unstable_by(|a, b| b.cmp(a));
    for (_, path) in paths.into_iter().skip(KEEP) {
        let _ = fs::remove_file(path);
    }
    Ok(id)
}
pub fn valid_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn read_blob(dir: &Path, id: &str) -> R<Vec<u8>> {
    require(valid_id(id), "Résultat invalide")?;
    check_dir(dir)?;
    let bytes = private_bytes(&dir.join(format!("{id}.sealed"))).map_err(|_| {
        err("Résultat absent ou non privé. Conservation limitée aux 100 dernières sorties.")
    })?;
    require(state::digest(&bytes) == id, "Résultat altéré")?;
    Ok(bytes)
}
fn decrypt(bytes: &[u8], secret: &[u8]) -> R<String> {
    let (domain, data) = match bytes.strip_prefix(V2) {
        Some(tail) => (V2, tail),
        None => (DOMAIN, bytes),
    };
    require(
        data.len() >= 28 && secret.len() == 32,
        "Format de résultat invalide",
    )?;
    let plain = decrypt_aead(
        Cipher::aes_256_gcm(),
        secret,
        Some(&data[..12]),
        domain,
        &data[28..],
        &data[12..28],
    )
    .map_err(|_| err("Déchiffrement impossible"))?;
    String::from_utf8(plain).map_err(|_| err("Résultat illisible"))
}
pub fn replay(id: &str) -> R<Value> {
    let (_, found) = audit::matching(1, |entry| entry.output.as_deref() == Some(id))?;
    require(!found.is_empty(), "Exécution absente du journal vérifié")?;
    let dir = folder();
    let bytes = read_blob(&dir, id)?;
    // Validate the signed reference and immutable ciphertext before prompting.
    guard::unlock(
        crate::authorization::Operation::ResultRead,
        "Lire ce compte rendu d’exécution",
    )?;
    audit::logged(
        "result-read",
        json!({"origin":"interactive","asset":id}),
        || read_result(&dir, &bytes),
    )
}
fn read_result(dir: &Path, bytes: &[u8]) -> R<Value> {
    let legacy = !bytes.starts_with(V2);
    let file = dir.join("output.key");
    let old = legacy && file.try_exists()?;
    let secret = if old {
        audit::key_file(&file)?
    } else {
        guard::result_key(legacy, false, None, true)?
    };
    if !legacy {
        require(
            private_bytes(&dir.join("key-v2.id"))? == state::digest(&secret).as_bytes(),
            "Clé du Trousseau différente",
        )?;
    }
    let warning = if old {
        "Ancienne clé sur disque · lance eclipse --protect-results pour la transférer au Trousseau.\n\n"
    } else {
        ""
    };
    Ok(json!({"text":format!("{warning}{}",decrypt(bytes,&secret)?)}))
}
pub fn protect_legacy() -> R {
    let dir = folder();
    check_dir(&dir)?;
    let _lock = lock(&dir.join("archive"))?;
    let file = dir.join("output.key");
    let key = audit::key_file(&file)?;
    confirm("TRANSFÉRER ET RETIRER output.key")?;
    guard::unlock(
        crate::authorization::Operation::MigrateResults,
        "Transférer et retirer l’ancienne clé locale des résultats",
    )?;
    let stored = guard::result_key(true, true, Some(&key), true)?;
    let verified = guard::result_key(true, false, None, true)?;
    require(
        *key == *stored && *key == *verified,
        "Clé différente. Original conservé",
    )?;
    verify_legacy(&dir, &verified)?;
    require(
        *audit::key_file(&file)? == *verified,
        "Clé modifiée. Original conservé",
    )?;
    audit::interactive("protect-results", || {
        fs::remove_file(&file)?;
        fs::File::open(&dir)?.sync_all()
    })
}
fn verify_legacy(dir: &Path, verified: &[u8]) -> R {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "sealed") {
            let id = path
                .file_stem()
                .and_then(|v| v.to_str())
                .ok_or_else(|| err("Nom incorrect"))?;
            let bytes = read_blob(dir, id)?;
            if !bytes.starts_with(V2) {
                drop(Zeroizing::new(decrypt(&bytes, verified)?));
            }
        }
    }
    Ok(())
}
fn clean(s: &str) -> String {
    let mut value = String::new();
    for c in s.chars() {
        if value.len() >= MAX_REPORT {
            value.push_str("\n[… sortie limitée à 256 Kio …]");
            break;
        }
        if matches!(c, '\n' | '\t') {
            value.push(c)
        } else if c.is_control()
            || matches!(c,'\u{061c}'|'\u{200b}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}')
        {
            value.push('�')
        } else {
            value.push(c)
        }
    }
    value
}
#[derive(Default)]
pub struct Trace {
    pub bytes: Vec<u8>,
    pub code: Option<i32>,
    last: Option<Instant>,
}
impl Trace {
    pub fn push(&mut self, chunk: &[u8]) -> R {
        require(
            self.bytes.len() + chunk.len() <= crate::LIMIT as usize,
            "La sortie dépasse 1 Mio",
        )?;
        self.bytes.extend_from_slice(chunk);
        if desktop::active() && self.last.is_none_or(|t| t.elapsed().as_millis() >= 100) {
            self.last = Some(Instant::now());
            let tail = &self.bytes[self.bytes.len().saturating_sub(8192)..];
            desktop::live(&clean(&String::from_utf8_lossy(tail)));
        }
        Ok(())
    }
}

pub fn run(
    event: &str,
    label: &str,
    mut details: Value,
    work: impl FnOnce(&mut Trace) -> R<String>,
) -> R<String> {
    let at = now();
    details["started"] = json!(at);
    audit::record(&format!("{event}-begin"), true, details.clone())?;
    let start = Instant::now();
    desktop::begin(label);
    let mut trace = Trace::default();
    let result = work(&mut trace);
    let elapsed = start.elapsed().as_millis() as u64;
    let finished = now();
    let code = trace
        .code
        .map(|n| format!(" · code de sortie {n}"))
        .unwrap_or_default();
    let message = match &result {
        Ok(value) if value.trim().is_empty() => "Aucune sortie produite.".to_owned(),
        Ok(value) => clean(value),
        Err(e) => format!(
            "{}\n{}",
            safe(&e.to_string()),
            clean(&String::from_utf8_lossy(&trace.bytes))
        ),
    };
    let status = if result.is_ok() { "Réussi" } else { "Échec" };
    let mut report = format!(
        "{label} · {status}{code} · {elapsed} ms\nDébut {at}\nFin   {finished}\n\n{message}"
    );
    details["finished"] = json!(finished);
    details["duration_ms"] = json!(elapsed);
    details["exit"] = json!(trace.code);
    match archive(&folder(), &report) {
        Ok(id) => details["output"] = json!(id),
        Err(_) => {
            details["archive"] =
                json!("Sortie non enregistrée · vérifier le Trousseau et le stockage");
            eprintln!("Eclipse · résultat non archivé. Vérifier le Trousseau et le stockage.");
            report.push_str("\nAttention · sortie non enregistrée dans Activité.");
        }
    }
    desktop::receipt(&report);
    details["outcome"] = json!(audit::outcome(&result));
    audit::record(event, result.is_ok(), details)
        .map_err(|_| err("Échec de journalisation finale. Vérifier l’état avant de réessayer"))?;
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_key_never_creates_pin_or_result() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap().join("results");
        assert!(archive_using(&dir, "synthetic", |_| Ok(Zeroizing::new(vec![1; 31]))).is_err());
        assert!(!dir.join("key-v2.id").exists());
    }
    #[test]
    fn key_denial_and_rotation_do_not_replace_results() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap().join("results");
        let archive = |key, initial| {
            archive_using(&dir, "sample", |first| {
                assert_eq!(first, initial);
                require(key != 0, "Denied")?;
                Ok(Zeroizing::new(vec![key; 32]))
            })
        };
        assert!(archive(0, true).is_err());
        let id = archive(1, true).unwrap();
        assert!(archive(2, false).is_err());
        assert!(archive(0, false).is_err());
        assert!(archive(1, false).is_ok());
        assert!(!dir.join("output.key").exists());
        assert_eq!(
            decrypt(&read_blob(&dir, &id).unwrap(), &[1; 32]).unwrap(),
            "sample"
        );
        let path = dir.join(format!("{id}.sealed"));
        fs::remove_file(dir.join("key-v2.id")).unwrap();
        assert!(archive_using(&dir, "sample", |_| panic!("reinitialization")).is_err());
        fs::hard_link(&path, dir.join("link")).unwrap();
        assert!(read_blob(&dir, &id).is_err());
    }
    #[test]
    fn archive_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap().join("results");
        check_dir(&dir).unwrap();
        let text = "private-example\n📝";
        let id = archive_with(&dir, text, &[7; 32]).unwrap();
        assert_eq!(
            decrypt(&read_blob(&dir, &id).unwrap(), &[7; 32]).unwrap(),
            text
        );
        let path = dir.join(format!("{id}.sealed"));
        let mut data = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&data).contains("private-example"));
        data[28] ^= 1;
        fs::write(&path, data).unwrap();
        assert!(read_blob(&dir, &id).is_err());
        assert!(read_blob(&dir, "../unsafe").is_err());
    }
}

#[cfg(test)]
#[test]
fn legacy_compatibility_and_key_separation() {
    let mut tag = [0; 16];
    let nonce = [5; 12];
    let cipher = encrypt_aead(
        Cipher::aes_256_gcm(),
        &[8; 32],
        Some(&nonce),
        DOMAIN,
        b"example",
        &mut tag,
    )
    .unwrap();
    let bytes = [nonce.as_slice(), &tag, &cipher].concat();
    assert_eq!(decrypt(&bytes, &[8; 32]).unwrap(), "example");
    assert!(decrypt(&bytes, &[9; 32]).is_err());
    assert!(decrypt(&[V2, &bytes].concat(), &[8; 32]).is_err());
    assert!(decrypt(V2, &[8; 32]).is_err());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap().join("results");
    check_dir(&dir).unwrap();
    let path = dir.join(format!("{}.sealed", state::digest(&bytes)));
    write(&path, &bytes).unwrap();
    archive_with(&dir, "new", &[1; 32]).unwrap();
    verify_legacy(&dir, &[8; 32]).unwrap();
    assert!(verify_legacy(&dir, &[1; 32]).is_err());
    fs::write(path, b"broken").unwrap();
    assert!(verify_legacy(&dir, &[8; 32]).is_err());
}
