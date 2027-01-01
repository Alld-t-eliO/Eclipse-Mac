//! SQLite never opens a database pathname. Only authenticated snapshots reach disk.
use super::freshness::{Anchor, Head, Keychain, Registry};
use super::*;
use openssl::{
    rand::rand_bytes,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};
use rusqlite::{params, Connection, MAIN_DB};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, io::AsRawFd},
    path::Path,
};
use zeroize::Zeroizing;
const MAGIC: &[u8] = b"Eclipse.Memory.1";
const CAP: usize = budget::CAP as usize;
pub fn sql<T>(v: rusqlite::Result<T>) -> R<T> {
    v.map_err(|e| match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DiskFull) => Issue::Capacity.error(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
            Issue::Corrupt.error()
        }
        Some(rusqlite::ErrorCode::OperationInterrupted) => Issue::Interrupted.error(),
        _ => err("Mémoire SQLite indisponible ou invalide"),
    })
}
// The sealed image is hashed twice per publication. Keep the existing
// lowercase SHA-256 representation, using the linked OpenSSL implementation.
pub(super) fn image_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in openssl::sha::sha256(bytes) {
        write!(hex, "{byte:02x}").expect("String write");
    }
    hex
}
#[test]
fn image_digest_compatibility() {
    for n in [0, 1, 55, 64, 65537, 1048576] {
        let data = vec![0xab; n];
        assert_eq!(image_digest(&data), state::digest(&data));
    }
}
fn crypt(data: &[u8], key: &[u8], seal: bool) -> R<Vec<u8>> {
    require(key.len() == 32, "Clé indisponible")?;
    let fail = || Issue::Authentication.error();
    if seal {
        let mut iv = [0; 12];
        rand_bytes(&mut iv)?;
        let mut tag = [0; 16];
        let body = encrypt_aead(Cipher::aes_256_gcm(), key, Some(&iv), MAGIC, data, &mut tag)?;
        Ok([MAGIC, &iv, &tag, &body].concat())
    } else {
        let b = data
            .strip_prefix(MAGIC)
            .filter(|v| v.len() > 28)
            .ok_or_else(fail)?;
        decrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(&b[..12]),
            MAGIC,
            &b[28..],
            &b[12..28],
        )
        .map_err(|_| fail())
    }
}
#[cfg(target_os = "macos")]
pub(super) fn acl(f: &File) -> R {
    use std::ffi::c_void;
    extern "C" {
        fn acl_get_fd_np(fd: i32, kind: i32) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, pos: i32, out: *mut *mut c_void) -> i32;
        fn acl_free(p: *mut c_void) -> i32;
    }
    unsafe {
        let a = acl_get_fd_np(f.as_raw_fd(), 0x100);
        if a.is_null() {
            return require(
                std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT),
                "ACL indéterminée",
            );
        }
        let mut entry = std::ptr::null_mut();
        let result = acl_get_entry(a, 0, &mut entry);
        let code = std::io::Error::last_os_error().raw_os_error();
        acl_free(a);
        require(
            result < 0 && code == Some(libc::EINVAL),
            "ACL supplémentaire ou indéterminée",
        )
    }
}
#[cfg(not(target_os = "macos"))]
pub(super) fn acl(_: &File) -> R {
    Err(err("macOS requis"))
}
fn verify(f: &File, dir: bool) -> R {
    let m = f.metadata()?;
    require(
        m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == if dir { 0o700 } else { 0o600 }
            && if dir {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            },
        "Permissions non privées",
    )
    .map_err(|_| Issue::Permission.error())?;
    acl(f).map_err(|_| Issue::Permission.error())
}
// Exact byte comparison with bounded scratch space, plus the same file identity checks as read().
fn matches_image(path: &Path, expected: &[u8]) -> R<bool> {
    let mut file = regular_input(path)?;
    verify(&file, false)?;
    let before = file.metadata()?;
    if before.len() != expected.len() as u64 {
        return Ok(false);
    }
    let mut buf = [0u8; 32768];
    for chunk in expected.chunks(buf.len()) {
        file.read_exact(&mut buf[..chunk.len()])?;
        if &buf[..chunk.len()] != chunk {
            return Ok(false);
        }
    }
    crate::files::verify_source(&before, &file.metadata()?)?;
    Ok(true)
}
fn read(p: &Path) -> R<Vec<u8>> {
    let f = regular_input(p)?;
    verify(&f, false)?;
    let m = f.metadata()?;
    require(m.len() <= CAP as u64 + 64, "Base trop volumineuse")?;
    let mut data = Vec::new();
    (&f).take(CAP as u64 + 65).read_to_end(&mut data)?;
    crate::files::verify_source(&m, &f.metadata()?)?;
    require(data.len() as u64 == m.len(), "Base incomplète")?;
    Ok(data)
}
pub(super) fn connection(data: Option<&[u8]>) -> R<Connection> {
    let mut c = sql(Connection::open_in_memory())?;
    if let Some(b) = data {
        sql(c.deserialize_read_exact(MAIN_DB, b, b.len(), false))?
    }
    sql(c.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA journal_mode=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;"))?;
    let page_size: i64 = sql(c.query_row("PRAGMA page_size", [], |row| row.get(0)))?;
    let pages = budget::CAP / page_size;
    let limit: i64 = sql(
        c.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
            row.get(0)
        }),
    )?;
    if limit > pages {
        return Err(Issue::Capacity.error());
    }
    let version: i64 = sql(c.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if version == 0 && data.is_none() {
        sql(c.execute_batch(include_str!("schema.sql")))?;
    } else {
        require(
            matches!(version, 1 | 2),
            "Version de mémoire non prise en charge",
        )?;
    }
    if version < 2 {
        sql(c.execute_batch("BEGIN IMMEDIATE;
        CREATE TABLE active_rules(asset TEXT NOT NULL,rule TEXT NOT NULL,incident TEXT NOT NULL,PRIMARY KEY(asset,rule));
        INSERT OR REPLACE INTO active_rules SELECT asset,json_extract(body,'$.rule'),id FROM incidents WHERE json_extract(body,'$.closed') IS NULL ORDER BY at,rowid;
        PRAGMA user_version=2; COMMIT;"))?;
    }
    sql(c.execute_batch("CREATE TABLE IF NOT EXISTS relations(asset TEXT NOT NULL,id TEXT NOT NULL,at INTEGER NOT NULL,body TEXT NOT NULL,PRIMARY KEY(asset,id));CREATE INDEX IF NOT EXISTS relations_time ON relations(asset,at DESC);"))?;
    let status: String = sql(c.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0)))?;
    if status != "ok" {
        return Err(Issue::Corrupt.error());
    }
    Ok(c)
}
// Only errors raised at the session lock may be treated as transient contention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Issue {
    Busy,
    Stale,
    Permission,
    Capacity,
    Disk,
    Corrupt,
    Interrupted,
    Keychain(&'static str, Option<i32>),
    Freshness(&'static str),
    Authentication,
    Storage,
}
impl Issue {
    pub fn public_failure(self) -> bool {
        matches!(
            self,
            Self::Stale
                | Self::Permission
                | Self::Busy
                | Self::Capacity
                | Self::Disk
                | Self::Corrupt
                | Self::Interrupted
        )
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Stale => "stale",
            Self::Permission => "permissions",
            Self::Capacity => "capacity",
            Self::Disk => "disk",
            Self::Corrupt => "corrupt",
            Self::Interrupted => "interrupted",
            Self::Keychain(..) => "keychain",
            Self::Freshness(_) => "freshness",
            Self::Authentication => "authentication",
            Self::Storage => "storage",
        }
    }
    pub fn error(self) -> std::io::Error {
        std::io::Error::other(self)
    }
    fn keychain(stage: &'static str, e: std::io::Error) -> std::io::Error {
        let status = e
            .get_ref()
            .and_then(|v| v.downcast_ref::<guard::KeychainStatus>())
            .map(|e| e.0);
        Self::Keychain(stage, status).error()
    }
    pub fn from_error(e: &std::io::Error) -> Self {
        if matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
            return Self::Disk;
        }
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Self::Permission;
        }
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Self::Interrupted;
        }
        e.get_ref()
            .and_then(|v| v.downcast_ref::<Self>())
            .copied()
            .unwrap_or(Self::Storage)
    }
}
impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Capacity => {
                "Capacité de la mémoire atteinte. Écriture refusée, vérifier la rétention."
            }
            Self::Disk => "Espace disque insuffisant pour la copie chiffrée.",
            Self::Corrupt => "Mémoire SQLite corrompue. Vérification requise.",
            Self::Interrupted => "Transaction interrompue. Vérifier la dernière génération.",
            Self::Stale => "Données périmées, actualiser la sélection.",
            Self::Permission => "Accès au stockage refusé.",
            Self::Busy => "Mémoire occupée. Réessaie dans quelques instants.",
            Self::Keychain(..) => "Clé ou ancre du Trousseau indisponible.",
            Self::Freshness(reason) => reason,
            Self::Authentication => "Mémoire non authentifiée",
            Self::Storage => "Lecture de la mémoire impossible.",
        })
    }
}
impl std::error::Error for Issue {}

fn session(dir: &Path) -> R<File> {
    let path = dir.join("session");
    // Bounded backoff, no replay of the operation or its authorization.
    let mut delays = [20, 40, 80, 160, 320, 480].into_iter();
    loop {
        match lock(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let Some(ms) = delays.next() else {
                    return Err(Issue::Busy.error());
                };
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
            result => return result,
        }
    }
}

pub fn root() -> std::path::PathBuf {
    state::app().join("Monitoring.noindex")
}
pub fn present() -> R<bool> {
    let p = root().join("memory.sealed");
    require(!p.is_symlink(), "Lien inattendu")?;
    if !p.try_exists()?
        && root().try_exists()?
        && Keychain::BACKGROUND
            .load()
            .map_err(|e| Issue::keychain("anchor", e))?
            .is_some()
    {
        return Err(err("Mémoire absente · supervision suspendue"));
    }
    p.try_exists()
}
pub fn access<T>(
    create: bool,
    interactive: bool,
    update: bool,
    op: impl FnOnce(&Connection) -> R<T>,
) -> R<T> {
    let dir = root();
    require(create || present()?, "Centre non initialisé")?;
    private(&dir)?;
    let held = session(&dir)?;
    let exists = present()?;
    require(create || exists, "Mémoire absente")?;
    // The OS may ask the owner for access. Never hold the session during UI.
    let result = if interactive {
        let image = if exists {
            Some(dir.join("memory.sealed").symlink_metadata()?)
        } else {
            None
        };
        drop(held);
        let key = guard::monitor_key(!exists, true).map_err(|e| Issue::keychain("key", e))?;
        let initial = Keychain { interactive: true }
            .load()
            .map_err(|e| Issue::keychain("anchor", e))?;
        let _held = session(&dir)?;
        if exists != present()? {
            return Err(Issue::Stale.error());
        }
        if let Some(old) = image {
            crate::files::verify_source(&old, &dir.join("memory.sealed").symlink_metadata()?)
                .map_err(|_| Issue::Stale.error())?;
        }
        // Verify this operation's anchor against the authenticated image under lock.
        // Writes still require a fresh, noninteractive compare-and-swap.
        checked(&dir, &key, update, &OwnerRead(initial), None, op)
    } else {
        let key = guard::monitor_key(!exists, false).map_err(|e| Issue::keychain("key", e))?;
        let result = checked(&dir, &key, update, &Keychain::BACKGROUND, None, op);
        drop(held);
        result
    };
    result.inspect_err(|_| {
        let _ = audit::record("monitor-storage", false, json!({"origin":"monitor"}));
    })
}
struct OwnerRead(Option<Anchor>);
impl Registry for OwnerRead {
    fn load(&self) -> R<Option<Anchor>> {
        Ok(self.0.clone())
    }
    fn replace(&self, expected: &Option<Anchor>, next: &Anchor) -> R {
        Keychain::BACKGROUND.replace(expected, next)
    }
}
#[cfg(test)]
#[derive(Default)]
struct TestRegistry(std::cell::RefCell<Option<Anchor>>, std::cell::Cell<bool>);
#[cfg(test)]
impl Registry for TestRegistry {
    fn load(&self) -> R<Option<Anchor>> {
        require(!self.1.get(), "Trousseau indisponible")?;
        Ok(self.0.borrow().clone())
    }
    fn replace(&self, expected: &Option<Anchor>, next: &Anchor) -> R {
        require(&self.load()? == expected, "Conflit")?;
        self.0.replace(Some(next.clone()));
        Ok(())
    }
}
pub fn token() -> R<String> {
    let dir = root();
    private(&dir)?;
    let _lock = session(&dir)?;
    Ok(image_digest(&read(&dir.join("memory.sealed"))?))
}
pub fn recover(expected: &str) -> R {
    let dir = root();
    private(&dir)?;
    let key = guard::monitor_key(false, true)?;
    let _lock = session(&dir)?;
    checked(
        &dir,
        &key,
        true,
        &Keychain::BACKGROUND,
        Some(expected),
        quarantine,
    )
}
fn quarantine(c: &Connection) -> R {
    // A replay must not silently restore remote permissions, pending notifications or learned trust.
    sql(c.execute_batch("DELETE FROM notification_preferences; DELETE FROM active_rules; INSERT INTO active_rules SELECT asset,json_extract(body,'$.rule'),id FROM incidents WHERE json_extract(body,'$.closed') IS NULL; UPDATE monitoring_settings SET body=json_set(body,'$.enabled',json('false'),'$.learning',json('false'),'$.mode','silent'); UPDATE assets SET body=json_set(body,'$.trusted',json('false')); DELETE FROM inventory;"))?;
    Ok(())
}
fn checked<T>(
    dir: &Path,
    key: &[u8],
    update: bool,
    registry: &dyn Registry,
    recovery: Option<&str>,
    op: impl FnOnce(&Connection) -> R<T>,
) -> R<T> {
    let folder = File::open(dir)?;
    verify(&folder, true)?;
    let path = dir.join("memory.sealed");
    require(!path.is_symlink(), "Lien inattendu")?;
    let prior = if path.try_exists()? {
        Some(read(&path)?)
    } else {
        None
    };
    let mut c = match prior.as_ref() {
        Some(data) => connection(Some(&Zeroizing::new(crypt(data, key, false)?)))?,
        None => connection(None)?,
    };
    let anchor = registry.load().map_err(|e| Issue::keychain("anchor", e))?;
    let anchor = if let Some(token) = recovery {
        if let Some(marker) = anchor.as_ref() {
            let expected = marker.pending.as_ref().or(marker.current.as_ref());
            require(
                expected.is_none_or(|h| h.digest != token),
                "Image déjà reconnue, actualiser la vue",
            )?;
        }
        require(
            update && prior.as_deref().is_some_and(|b| image_digest(b) == token),
            "Image modifiée depuis la confirmation",
        )?;
        anchor
    } else {
        freshness::verify(registry, anchor, prior.as_deref(), &c)?
    };
    let tx = sql(c.transaction())?;
    let initial = tx.total_changes();
    if update {
        // Even a full legacy image must be allowed to execute a space-reducing operation.
        budget::headroom(&tx, 0, true)?;
    }
    let result = op(&tx)?;
    if update && (prior.is_none() || recovery.is_some() || tx.total_changes() != initial) {
        budget::headroom(&tx, 0, false)?;
        let stamp = freshness::next(&tx, &anchor)?;
        sql(tx.commit())?;
        let bytes = sql(c.serialize(MAIN_DB))?;
        if bytes.len() > CAP {
            return Err(Issue::Capacity.error());
        }
        // The atomic replacement needs space alongside the current ciphertext.
        if fs2::available_space(dir)? < bytes.len() as u64 + 64 + 1024 * 1024 {
            return Err(Issue::Disk.error());
        }
        let data = crypt(&bytes, key, true)?;
        drop(bytes);
        drop(c);
        let mut t = tempfile::NamedTempFile::new_in(dir)?;
        verify(t.as_file(), false)?;
        t.write_all(&data)?;
        t.as_file().sync_all()?;
        require(matches_image(t.path(), &data)?, "Écriture incomplète")?;
        let new_meta = t.as_file().metadata()?;
        crate::files::verify_source(&new_meta, &t.path().symlink_metadata()?)?;
        let now = dir.symlink_metadata()?;
        let old = folder.metadata()?;
        require(
            now.dev() == old.dev() && now.ino() == old.ino(),
            "Dossier remplacé",
        )?;
        let head = Head {
            stamp,
            digest: image_digest(&data),
        };
        let staged = Anchor {
            current: anchor.as_ref().and_then(|a| a.current.clone()),
            pending: Some(head.clone()),
        };
        registry.replace(&anchor, &staged)?;
        if let Some(before) = prior {
            require(matches_image(&path, &before)?, "Mémoire remplacée")?;
            t.persist(&path).map_err(|e| e.error)?;
        } else {
            t.persist_noclobber(&path).map_err(|e| e.error)?;
        }
        folder.sync_all()?;
        let current = path.symlink_metadata()?;
        require(
            current.dev() == new_meta.dev() && current.ino() == new_meta.ino(),
            "Substitution de la mémoire",
        )?;
        require(matches_image(&path, &data)?, "Image remplacée")?;
        registry.replace(
            &Some(staged),
            &Anchor {
                current: Some(head),
                pending: None,
            },
        )?;
    }
    Ok(result)
}
pub fn put(
    c: &Connection,
    table: &'static str,
    asset: &str,
    id: &str,
    at: i64,
    value: &Value,
) -> R {
    let body = value.to_string();
    if body.len() >= 65536 {
        if body.len() > CAP {
            return Err(Issue::Capacity.error());
        }
        budget::headroom(c, body.len() as i64 + 16384, false)?;
    }
    sql(c.prepare_cached(&format!(
        "INSERT OR REPLACE INTO {table}(asset,id,at,body) VALUES(?1,?2,?3,?4)"
    )))
    .and_then(|mut q| sql(q.execute(params![asset, id, at, body])))?;
    Ok(())
}
pub fn rows(c: &Connection, table: &'static str, asset: &str, n: usize) -> R<Vec<Value>> {
    let mut q = sql(c.prepare(&format!(
        "SELECT body FROM {table} WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT ?2"
    )))?;
    let values = sql(q.query_map(params![asset, n as i64], |r| r.get::<_, String>(0)))?;
    values
        .map(|v| serde_json::from_str(&sql(v)?).map_err(|_| err("État invalide")))
        .collect()
}
pub fn last(c: &Connection, t: &'static str, a: &str) -> R<Value> {
    Ok(rows(c, t, a, 1)?.pop().unwrap_or(Value::Null))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn encrypted_transaction() -> R {
        let registry = TestRegistry::default();
        let tmp = tempfile::tempdir()?;
        let d = tmp.path().canonicalize()?.join("test");
        private(&d)?;
        let p = d.join("memory.sealed");
        let k = [1; 32];
        checked(&d, &k, true, &registry, None, |c| {
            put(c, "assets", "a", "1", 1, &json!("NEVER_ON_DISK"))
        })?;
        let b = read(&p)?;
        assert!(!b.windows(13).any(|s| s == b"NEVER_ON_DISK"));
        assert_eq!(
            checked(&d, &k, false, &registry, None, |c| last(c, "assets", "a"))?,
            "NEVER_ON_DISK"
        );
        assert!(checked(&d, &[2; 32], false, &registry, None, |_| Ok(())).is_err());
        assert!(checked(&d, &k, true, &registry, None, |c| {
            put(c, "assets", "a", "1", 2, &json!(2))?;
            Err::<(), _>(err("interruption"))
        })
        .is_err());
        assert_eq!(read(&p)?, b);
        fs::hard_link(&p, d.join("alias"))?;
        assert!(read(&p).is_err());
        fs::remove_file(d.join("alias"))?;
        let mut bad = b;
        bad[22] ^= 1;
        fs::write(&p, bad)?;
        assert!(checked(&d, &k, false, &registry, None, |_| Ok(())).is_err());
        Ok(())
    }
    #[test]
    fn migrate_and_limit() -> R {
        let mut c = sql(Connection::open_in_memory())?;
        sql(c.execute_batch(include_str!("schema.sql")))?;
        put(&c, "assets", "a", "current", 100, &json!("fixture"))?;
        let original = sql(c.serialize(MAIN_DB))?;
        let migrated = connection(Some(&original))?;
        assert_eq!(last(&migrated, "assets", "a")?, "fixture");
        assert_eq!(
            sql(migrated.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)))?,
            2
        );
        let size = sql(migrated.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0)))?;
        sql(migrated.execute_batch(&format!("PRAGMA max_page_count={size}")))?;
        assert!(put(
            &migrated,
            "assets",
            "a",
            "next",
            101,
            &json!("A".repeat(262144))
        )
        .is_err());
        assert_eq!(last(&migrated, "assets", "a")?, "fixture");
        Ok(())
    }
    #[test]
    fn sealed_full_rollback_and_retry() -> R {
        let root = tempfile::tempdir()?;
        let dir = root.path().canonicalize()?.join("sealed");
        private(&dir)?;
        let r = TestRegistry::default();
        let k = [42; 32];
        checked(&dir, &k, true, &r, None, |c| {
            put(c, "baselines", "a", "current", 0, &json!({"id":"fixture"}))?;
            for i in 0..400 {
                put(
                    c,
                    "observations",
                    "a",
                    &i.to_string(),
                    i,
                    &json!({"at":i,"raw":{"cpu":25}}),
                )?;
            }
            Ok(())
        })?;
        let image = read(&dir.join("memory.sealed"))?;
        let stamp = r.load()?;
        let p = Policy {
            capacity: 256,
            ..Policy::default()
        };
        let failure = checked(&dir, &k, true, &r, None, |c| {
            budget::rotate(c, "a", &p, 400)?;
            let n: i64 = sql(c.query_row("PRAGMA page_count", [], |row| row.get(0)))?;
            sql(c.execute_batch(&format!("PRAGMA max_page_count={n}")))?;
            put(c, "scans", "a", "full", 400, &json!("x".repeat(512 * 1024)))
        })
        .unwrap_err();
        assert_eq!(Issue::from_error(&failure), Issue::Capacity);
        assert!(matches_image(&dir.join("memory.sealed"), &image)?);
        assert_eq!(r.load()?, stamp);
        checked(&dir, &k, true, &r, None, |c| {
            assert_eq!(rows(c, "observations", "a", 500)?.len(), 400);
            budget::rotate(c, "a", &p, 400)
        })?;
        checked(&dir, &k, false, &r, None, |c| {
            assert_eq!(rows(c, "observations", "a", 500)?.len(), 256);
            assert_eq!(last(c, "baselines", "a")?["id"], "fixture");
            assert!(last(c, "scans", "a")?.is_null());
            Ok(())
        })
    }

    #[test]
    fn session_retries_only_contention() -> R {
        let root = tempfile::tempdir()?;
        let dir = root.path().canonicalize()?.join("test");
        private(&dir)?;
        let key = [27; 32];
        let registry = TestRegistry::default();
        checked(&dir, &key, true, &registry, None, |c| {
            put(c, "assets", "mac", "current", 100, &json!("fixture"))
        })?;
        let bytes = read(&dir.join("memory.sealed"))?;
        let anchor = registry.load()?;
        let held = session(&dir)?;
        let original = lock(&dir.join("session")).unwrap_err();
        assert_eq!(original.kind(), std::io::ErrorKind::WouldBlock);
        #[cfg(target_os = "macos")]
        assert_eq!(original.raw_os_error(), Some(35));
        assert_eq!(Issue::from_error(&session(&dir).unwrap_err()), Issue::Busy);
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(45));
            drop(held);
        });
        let _reader = session(&dir)?;
        release.join().unwrap();
        assert_eq!(
            checked(&dir, &key, false, &registry, None, |c| last(
                c, "assets", "mac"
            ))?,
            "fixture"
        );
        assert_eq!(read(&dir.join("memory.sealed"))?, bytes);
        assert_eq!(registry.load()?, anchor);
        Ok(())
    }

    #[test]
    fn keychain_errors_are_scoped_and_filtered() {
        for (stage, status) in [("key", -25300), ("key", -25308), ("anchor", -25293)] {
            let error =
                Issue::keychain(stage, std::io::Error::other(guard::KeychainStatus(status)));
            let view = memory_failure(&error);
            assert_eq!(view["memory_issue"], "keychain");
            assert_eq!(view["keychain_stage"], stage);
            assert_eq!(view["keychain_status"], status);
            assert!(view.get("inventory").is_none());
        }
        let view = memory_failure(&Issue::keychain("anchor", err("PRIVATE_FIXTURE")));
        assert!(!view.to_string().contains("PRIVATE_FIXTURE"));
        assert!(view["keychain_status"].is_null());
        const { assert!(!Keychain::BACKGROUND.interactive) };
    }

    #[test]
    fn memory_issues_are_not_interchangeable() -> R {
        let root = tempfile::tempdir()?;
        let dir = root.path().canonicalize()?.join("test");
        private(&dir)?;
        let registry = TestRegistry::default();
        let key = [11; 32];
        checked(&dir, &key, true, &registry, None, |_| Ok(()))?;
        let issue = |key: &[u8]| {
            Issue::from_error(&checked(&dir, key, false, &registry, None, |_| Ok(())).unwrap_err())
        };
        assert_eq!(issue(&[12; 32]), Issue::Authentication);
        registry.1.set(true);
        assert_eq!(issue(&key), Issue::Keychain("anchor", None));
        registry.1.set(false);
        registry.0.replace(None);
        assert_eq!(issue(&key).code(), "freshness");
        std::os::unix::fs::symlink("memory.sealed", dir.join("session.lock"))?;
        assert_eq!(
            Issue::from_error(&session(&dir).unwrap_err()),
            Issue::Storage
        );
        Ok(())
    }

    #[test]
    fn private_access() -> R {
        let registry = TestRegistry::default();
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir()?;
        let d = tmp.path().canonicalize()?.join("test");
        private(&d)?;
        let p = d.join("memory.sealed");
        let k = [2; 32];
        let held = lock(&d.join("session"))?;
        assert!(lock(&d.join("session")).is_err());
        drop(held);
        checked(&d, &k, true, &registry, None, |_| Ok(()))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
        assert!(read(&p).is_err());
        fs::rename(&p, d.join("other"))?;
        symlink(d.join("other"), &p)?;
        assert!(checked(&d, &k, true, &registry, None, |_| Ok(())).is_err());
        Ok(())
    }
    #[test]
    fn synthetic_cycle() -> R {
        let registry = TestRegistry::default();
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?.join("test");
        private(&dir)?;
        let key = [42; 32];
        let mut sample = collect::Sample::default();
        sample.facts.insert(
            "integrity".into(),
            (0..1000).map(|i| format!("SYNTHETIC_FILE_{i}")).collect(),
        );
        let start = std::time::Instant::now();
        let id = checked(&dir, &key, true, &registry, None, |c| {
            let v = baseline::observe(c, "mac", sample, true, 1000, &Policy::default())?;
            Ok(text(&v["id"]).to_owned())
        })?;
        checked(&dir, &key, true, &registry, None, |c| {
            baseline::select(c, "mac", "approve", &id, &["integrity".into()], 1100)
        })?;
        let filtered = checked(&dir, &key, false, &registry, None, |c| filtered(c, "mac"))?;
        let elapsed = start.elapsed();
        assert_eq!(filtered["versions"][0]["version"], 1);
        assert!(!filtered.to_string().contains("SYNTHETIC_FILE_"));
        println!(
            "synthetic 1000 / save + approve + read: {:?}, {} bytes",
            elapsed,
            read(&dir.join("memory.sealed"))?.len()
        );
        Ok(())
    }
    #[test]
    fn corrupt_schema() {
        assert!(connection(Some(&[1; 2048])).is_err())
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    #[test]
    fn migration_replay_and_commit_boundaries() -> R {
        let root = tempfile::tempdir()?;
        let dir = root.path().canonicalize()?.join("isolated");
        private(&dir)?;
        let path = dir.join("memory.sealed");
        let r = TestRegistry::default();
        let key = [33; 32];
        let mut legacy = connection(None)?;
        put(
            &legacy,
            "assets",
            "mac",
            "current",
            100,
            &json!({"state":"demo"}),
        )?;
        put(
            &legacy,
            "monitoring_settings",
            "mac",
            "current",
            100,
            &json!({"threshold":83,"mode":"advanced","learning":true,"enabled":true}),
        )?;
        sql(legacy.execute_batch("DROP TABLE relations;"))?;
        let original = crypt(&sql(legacy.serialize(MAIN_DB))?, &key, true)?;
        std::fs::write(&path, &original)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let read_state = || checked(&dir, &key, false, &r, None, |c| last(c, "assets", "mac"));
        assert!(read_state().is_err());
        assert_eq!(read(&path)?, original);
        assert!(checked(&dir, &key, true, &r, Some("incorrect"), |_| Ok(())).is_err());
        checked(
            &dir,
            &key,
            true,
            &r,
            Some(&state::digest(&original)),
            quarantine,
        )?;
        let p = checked(&dir, &key, false, &r, None, |c| Policy::load(c, "mac"))?;
        assert!(!p.enabled && !p.learning && p.mode == "silent");
        assert_eq!(p.limit("disk"), 83);
        let first = r.load()?.unwrap().current.unwrap();
        let first_file = read(&path)?;
        assert_eq!(read_state()?["state"], "demo");
        checked(&dir, &key, true, &r, None, |c| {
            put(c, "assets", "mac", "current", 110, &json!({"state":"new"}))
        })?;
        let second = r.load()?.unwrap().current.unwrap();
        let second_file = read(&path)?;
        assert_eq!(second.stamp.sequence, first.stamp.sequence + 1);
        assert_ne!(first.stamp.generation, second.stamp.generation);
        std::fs::write(&path, &first_file)?;
        assert!(read_state().is_err());
        assert!(checked(&dir, &key, true, &r, None, |_| Ok(())).is_err());
        assert_eq!(read(&path)?, first_file);
        // Crash after preparing the next marker, before rename. No automatic promotion.
        r.0.replace(Some(Anchor {
            current: Some(first),
            pending: Some(second.clone()),
        }));
        assert!(read_state().is_err());
        // Crash after rename, before final keychain acknowledgement.
        std::fs::write(&path, second_file)?;
        r.1.set(true);
        assert!(read_state().is_err());
        r.1.set(false);
        assert_eq!(read_state()?["state"], "new");
        assert_eq!(r.load()?.unwrap().current, Some(second));
        assert!(r.load()?.unwrap().pending.is_none());
        std::fs::write(&path, &first_file)?;
        checked(
            &dir,
            &key,
            true,
            &r,
            Some(&state::digest(&first_file)),
            |_| Ok(()),
        )?;
        assert_eq!(r.load()?.unwrap().current.unwrap().stamp.sequence, 3);
        assert_eq!(read_state()?["state"], "demo");
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn sealed_rc2_incident_restart() -> R {
    let temp = tempfile::tempdir()?;
    let d = temp.path().canonicalize()?.join("test");
    private(&d)?;
    let r = TestRegistry::default();
    let key = [51; 32];
    let fp = state::digest(b"mac:disk:load:disk:repos");
    let id = "00000000000000000000000000000001";
    checked(&d, &key, true, &r, None, |c| {
        let i = json!({"id":id,"rule":"disk","level":"REVIEW","opened":1000,"seen":1900,"count":2,"confidence":"medium","saturated":true,"reason":"97.0 · seuil 90 %","status":"pending","excepted":false,"fingerprint":fp});
        put(c, "incidents", "mac", id, 1900, &i)?;
        sql(c.execute("INSERT INTO active_rules VALUES ('mac','disk',?1)", [id]))?;
        events::decide(c, "mac", id, "temporary", "fixture", 1, 2000)
    })?;
    for (n, cpu) in [20., 5., 20.].into_iter().enumerate() {
        checked(&d, &key, true, &r, None, |c| {
            let mut s = collect::Sample::default();
            s.metrics.extend([
                ("cpu".into(), cpu),
                ("ram".into(), 35.),
                ("disk".into(), 97.),
            ]);
            baseline::observe(
                c,
                "mac",
                s,
                false,
                2100 + n as i64 * 900,
                &Policy::default(),
            )?;
            let i = events::active(c, "mac", "disk")?.unwrap();
            assert_eq!(i["id"], id);
            assert_eq!(i["opened"], 1000);
            assert_eq!(i["count"], n + 3);
            assert_eq!(i["excepted"], true);
            assert_ne!(i["fingerprint"], fp);
            assert_eq!(last(c, "exceptions", "mac")?["expires"], 5600);
            assert_eq!(last(c, "user_decisions", "mac")?["fingerprint"], fp);
            Ok(())
        })?;
    }
    checked(&d, &key, false, &r, None, |c| {
        assert_eq!(events::active(c, "mac", "disk")?.unwrap()["count"], 5);
        assert_eq!(rows(c, "incidents", "mac", 8)?.len(), 1);
        Ok(())
    })
}

#[test]
fn decision_survives_sealed_restart() -> R {
    let temp = tempfile::tempdir()?;
    let d = temp.path().canonicalize()?.join("test");
    private(&d)?;
    let registry = TestRegistry::default();
    let key = [39; 32];
    checked(&d, &key, true, &registry, None, |c| {
        events::detect(c, "vps", 100, "listener", "REVIEW", "component", "test")?;
        events::detect(c, "vps", 110, "listener", "REVIEW", "component", "test")?;
        let item = events::active(c, "vps", "listener")?.unwrap();
        events::decide(
            c,
            "vps",
            text(&item["id"]),
            "false_positive",
            "SYNTHETIC_PRIVATE",
            0,
            120,
        )
    })?;
    assert!(!read(&d.join("memory.sealed"))?
        .windows(17)
        .any(|s| s == b"SYNTHETIC_PRIVATE"));
    checked(&d, &key, false, &registry, None, |c| {
        let i = events::active(c, "vps", "listener")?.unwrap();
        assert_eq!(i["status"], "false_positive");
        assert_eq!(
            last(c, "user_decisions", "vps")?["note"],
            "SYNTHETIC_PRIVATE"
        );
        assert!(events::active(c, "mac", "listener")?.is_none());
        Ok(())
    })
}

#[cfg(test)]
#[path = "io_tests.rs"]
mod io_tests;
