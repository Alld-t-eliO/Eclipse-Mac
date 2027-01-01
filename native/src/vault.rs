use crate::{
    ask, audit, guard,
    state::{infra, Profile},
    support::*,
};
use openssl::{
    rand::rand_bytes,
    symm::{Cipher, Crypter, Mode},
};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};
use zeroize::Zeroizing;
const MB: u64 = 1048576;
pub fn policy() -> R<Value> {
    let mut v = json!({"cpu":90,"ram":85,"disk":85,"tls_days":30,"keep":3,"quota_mib":4096,"reserve_mib":2048});
    let overrides = load(&infra().join("limits.json"), json!({}))?;
    for (k, x) in overrides.as_object().ok_or_else(|| err("Settings"))? {
        validate(k, x)?;
        v[k] = x.clone();
    }
    Ok(v)
}
fn validate(k: &str, x: &Value) -> R {
    let max = match k {
        "keep" | "ram" | "cpu" | "disk" => 100,
        "tls_days" => 365,
        "quota_mib" | "reserve_mib" => 1048576,
        _ => 0,
    };
    require(
        x.as_u64().is_some_and(|n| (1..=max).contains(&n)),
        "Valeur incorrecte · réglage",
    )
}
pub fn config() -> R {
    let mut v = policy()?;
    for (k, x) in v.as_object_mut().unwrap() {
        let s = ask(&format!("{k} [{x}]"))?;
        if !s.is_empty() {
            *x = serde_json::from_str(&s)?;
            validate(k, x)?;
        }
    }
    guard::unlock(
        crate::authorization::Operation::StoragePolicy,
        "Modifier les règles de stockage et d’alerte",
    )?;
    audit::logged("policy", v.clone(), || {
        save(&infra().join("limits.json"), &v)
    })
}
pub(crate) fn crypt(key: &[u8], h: &[u8], mode: Mode) -> R<Crypter> {
    require(key.len() == 32 && h.len() >= 12, "Clé ou nonce incorrect")?;
    let mut c = Crypter::new(Cipher::aes_256_gcm(), mode, key, Some(&h[h.len() - 12..]))?;
    c.aad_update(h)?;
    Ok(c)
}
pub fn backup(p: &Profile, c: Command) -> R<String> {
    crate::notices::track("Sauvegarde", backup_inner(p, c))
}
fn backup_inner(p: &Profile, c: Command) -> R<String> {
    let _l = lock(&infra().join("vault"))?;
    let cfg = policy()?;
    let base = infra().join("backups");
    let dir = base.join(&p.name).join(&p.tag);
    private(&dir)?;
    let reserve = cfg["reserve_mib"].as_u64().unwrap() * MB;
    let (left, first) = capacity(&base, cfg["quota_mib"].as_u64().unwrap() * MB)?;
    require(
        left >= 1056,
        "Quota insuffisant. Vérifier les copies dans Sauvegardes",
    )?;
    let key = guard::key(first)?;
    crate::network::current(p)?;
    encrypt_archive(
        c,
        &dir,
        left,
        reserve,
        &key,
        cfg["keep"].as_u64().unwrap() as usize,
    )
}
fn capacity(base: &Path, mut left: u64) -> R<(u64, bool)> {
    let mut first = true;
    if !base.try_exists()? {
        return Ok((left, true));
    }
    for item in walkdir::WalkDir::new(base).follow_root_links(false) {
        let f = item?;
        require(!f.file_type().is_symlink(), "Lien inattendu")?;
        if f.file_type().is_file() {
            left = left.saturating_sub(f.metadata()?.len());
            if f.path().extension().is_some_and(|x| x == "ecl") {
                first = false;
            }
        }
    }
    Ok((left, first))
}

fn copies(dir: &Path) -> R<Vec<std::path::PathBuf>> {
    let mut paths = Vec::new();
    if dir.try_exists()? {
        for entry in fs::read_dir(dir)? {
            let f = entry?;
            let name = f.file_name();
            let name = name.to_string_lossy();
            if f.file_type()?.is_file() && name.starts_with("snapshot-") && name.ends_with(".ecl") {
                paths.push(f.path());
            }
        }
    }
    paths.sort_unstable_by(|a, b| b.cmp(a));
    Ok(paths)
}

pub fn calendar() -> R<String> {
    use jiff::{SignedDuration, Zoned};
    let jobs = load(&crate::tasks::jobs(), json!([]))?;
    let profiles = crate::state::read_profiles(false)?;
    let mut due = Vec::new();
    let now = Zoned::now();
    for job in jobs
        .as_array()
        .ok_or_else(|| err("Registre de tâches invalide"))?
    {
        let cmd = &job["command"];
        let (action, profile, tag) = if cmd[0] == "infra" && cmd[1] == "backup" {
            ("Copie", &cmd[2], &cmd[4])
        } else if cmd[0] == "verify-backup" {
            ("Vérification", &cmd[1], &cmd[2])
        } else if cmd[0] == "restore-test" {
            ("Essai local", &Value::Null, &Value::Null)
        } else {
            continue;
        };
        if job["enabled"] != true {
            continue;
        }
        let Some(delay) = crate::tasks::remaining(job) else {
            continue;
        };
        let when = now
            .checked_add(SignedDuration::from_secs(delay.max(0)))
            .map_err(|_| err("Date invalide"))?;
        let date = if delay <= 0 {
            "Échue".to_string()
        } else {
            when.strftime("%d/%m/%Y %H:%M").to_string()
        };
        let target = if profile.is_null() {
            String::new()
        } else if profiles.iter().any(|p| p.name == *profile && p.tag == *tag) {
            crate::state::text(profile).to_owned()
        } else {
            "profil à revoir".to_owned()
        };
        due.push((
            when,
            crate::term::safe(&format!(
                "{date} · {action} {target} · {}",
                crate::state::text(&job["name"])
            )),
        ));
    }
    due.sort_unstable();
    let mut lines =
        vec!["Prochaines échéances locales · exécution via --run-due ou agent activé".to_string()];
    if due.is_empty() {
        lines.push("Aucune tâche de sauvegarde active".into());
    }
    lines.extend(due.into_iter().map(|(_, s)| s));
    lines.push("Dernières opérations".into());
    lines.extend(crate::notices::lines("backup")?.into_iter().take(4));
    Ok(lines.join("\n"))
}
fn estimate(sizes: &[u64]) -> Option<u64> {
    let mut values = sizes.iter().take(5).copied().collect::<Vec<_>>();
    values.sort_unstable();
    values.get(values.len() / 2).copied()
}
pub fn status(p: &Profile) -> R<String> {
    let base = infra().join("backups");
    let cfg = policy()?;
    let (left, _) = capacity(&base, cfg["quota_mib"].as_u64().unwrap() * MB)?;
    let paths = copies(&base.join(&p.name).join(&p.tag))?;
    let mut msg = format!(
        "Quota global restant {} Mio · réserve {} Mio · {} copies · conservation {}",
        left / MB,
        cfg["reserve_mib"],
        paths.len(),
        cfg["keep"]
    );
    let mut sizes = Vec::new();
    for path in paths.iter().take(100) {
        let meta = path.symlink_metadata()?;
        require(meta.is_file(), "Archive inattendue")?;
        sizes.push(meta.len());
        let date = jiff::Timestamp::try_from(meta.modified()?)
            .map_err(|_| err("Date invalide"))?
            .to_zoned(jiff::tz::TimeZone::system());
        msg.push_str(&format!(
            "\n{} · {:.2} Mio · {}",
            date.strftime("%d/%m/%Y %H:%M"),
            meta.len() as f64 / MB as f64,
            crate::term::safe(&path.file_name().unwrap().to_string_lossy())
        ));
    }
    if let Some(size) = estimate(&sizes) {
        msg.push_str(&format!("\nProchaine copie estimée à {:.2} Mio · médiane des {} dernières tailles (valeur centrale haute)",size as f64/MB as f64,sizes.len().min(5)));
        if size > left
            || fs2::available_space(&base)?
                .saturating_sub(cfg["reserve_mib"].as_u64().unwrap() * MB)
                < size
        {
            msg.push_str("\nEspace disponible inférieur à l’estimation.");
        }
    } else {
        msg.push_str("\nEstimation disponible après la première sauvegarde.");
    }
    Ok(msg)
}

pub fn review(p: &Profile) -> R {
    let _lock = lock(&infra().join("vault"))?;
    let dir = infra().join("backups").join(&p.name).join(&p.tag);
    private(&dir)?;
    let paths = copies(&dir)?;
    let latest = paths.first().ok_or_else(|| err("Aucune copie"))?;
    guard::unlock(
        crate::authorization::Operation::BackupRead,
        "Vérifier la dernière sauvegarde",
    )?;
    let key = guard::key(false)?;
    audit::logged(
        "backup-verify",
        json!({"profile":p.name,"revision":p.tag}),
        || crate::notices::track("Vérification", verify_or_export(latest, None, &key, 0)),
    )?;
    ui_line!(
        "Intégrité vérifiée · copie conservée {}",
        crate::term::safe(&latest.display().to_string())
    );
    if paths.len() > 1 {
        let oldest = paths.last().unwrap();
        ui_line!(
            "Suppression facultative de la plus ancienne copie · {} · {} octets",
            crate::term::safe(&oldest.display().to_string()),
            oldest.metadata()?.len()
        );
        if ask(&format!(
            "Saisir SUPPRIMER {} ou Entrée pour conserver",
            p.name
        ))? == format!("SUPPRIMER {}", p.name)
        {
            guard::unlock(
                crate::authorization::Operation::BackupDelete,
                "Supprimer la plus ancienne sauvegarde",
            )?;
            crate::network::current(p)?;
            require(copies(&dir)? == paths, "Liste modifiée")?;
            audit::logged(
                "backup-prune",
                json!({"profile":p.name,"revision":p.tag,"file":oldest.file_name().unwrap().to_string_lossy()}),
                || {
                    verify_or_export(latest, None, &key, 0)?;
                    fs::remove_file(oldest)
                },
            )?;
        }
    } else {
        crate::term::pause()?;
    }
    Ok(())
}

fn encrypt_archive(
    c: Command,
    dir: &Path,
    mut left: u64,
    reserve: u64,
    key: &[u8],
    keep: usize,
) -> R<String> {
    require(keep > 0, "Valeur incorrecte · rétention")?;
    let mut h = [0; 16];
    h[..4].copy_from_slice(b"ECL5");
    rand_bytes(&mut h[4..])?;
    let mut enc = crypt(key, &h, Mode::Encrypt)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let mut total = 0;
    {
        let mut put = |data: &[u8]| -> R {
            let n = data.len() as u64;
            require(
                left >= n && fs2::available_space(dir)? >= reserve + n,
                "Quota ou réserve atteint. Vérifier les copies ou augmenter le quota",
            )?;
            tmp.write_all(data)?;
            left -= n;
            total += n;
            Ok(())
        };
        put(&h)?;
        let mut block = vec![0; 65552];
        stream(c, &[], 3600, |data| {
            let n = enc.update(data, &mut block)?;
            put(&block[..n])
        })?;
        let n = enc.finalize(&mut block)?;
        put(&block[..n])?;
        let mut tag = [0; 16];
        enc.get_tag(&mut tag)?;
        put(&tag)?;
    }
    require(total >= 1056, "Archive incomplète")?;
    tmp.as_file().sync_all()?;
    verify_or_export(tmp.path(), None, key, 0)?;
    crate::work::check()?;
    let stamp = jiff::Timestamp::now().as_nanosecond();
    let dest = dir.join(format!(
        "snapshot-{stamp}-{}.ecl",
        &crate::state::digest(&h)[..24]
    ));
    tmp.persist_noclobber(&dest).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()?;
    let old = copies(dir)?
        .into_iter()
        .filter(|path| path != &dest)
        .skip(keep - 1)
        .collect::<Vec<_>>();
    if !old.is_empty() {
        verify_or_export(&dest, None, key, 0)?;
        for path in old {
            fs::remove_file(path)?;
        }
    }
    Ok(dest.display().to_string())
}
fn decrypt(src: &Path, dst: &Path, key: &[u8], reserve: u64) -> R {
    verify_or_export(src, Some(dst), key, reserve)
}
fn verify_or_export(src: &Path, dst: Option<&Path>, key: &[u8], reserve: u64) -> R {
    verify_format(src, dst, key, reserve, b"ECL5")
}
pub(crate) fn verify_format(
    src: &Path,
    dst: Option<&Path>,
    key: &[u8],
    reserve: u64,
    magic: &[u8; 4],
) -> R {
    require(
        src.symlink_metadata()?.is_file()
            && match dst {
                Some(path) => !path.try_exists()?,
                None => true,
            },
        "Valeur incorrecte · source ou destination déjà existante",
    )?;
    let mut f = regular_input(src)?;
    let initial = f.metadata()?;
    let mut h = [0; 16];
    f.read_exact(&mut h)?;
    require(
        h.starts_with(magic) && initial.len() >= 32,
        "Format de sauvegarde incorrect",
    )?;
    let mut tag = [0; 16];
    let end = initial.len() - 16;
    f.seek(SeekFrom::Start(end))?;
    f.read_exact(&mut tag)?;

    let mut pass = |mut out: Option<&mut File>| -> R {
        f.seek(SeekFrom::Start(16))?;
        let mut left = end - 16;
        let mut dec = crypt(key, &h, Mode::Decrypt)?;
        dec.set_tag(&tag)?;
        let mut block = [0; 65536];
        let mut clear = Zeroizing::new(vec![0; 65552]);
        while left > 0 {
            crate::work::check()?;
            let n = left.min(65536) as usize;
            f.read_exact(&mut block[..n])?;
            let len = dec.update(&block[..n], &mut clear)?;
            if let Some(ref mut w) = out {
                w.write_all(&clear[..len])?;
            }
            left -= n as u64;
        }
        let n = dec
            .finalize(&mut clear)
            .map_err(|_| err("Échec de l’authentification"))?;
        if let Some(w) = out {
            w.write_all(&clear[..n])?;
        }
        crate::files::verify_source(&initial, &f.metadata()?)?;
        crate::files::verify_source(&initial, &src.symlink_metadata()?)
    };
    pass(None)?;
    let Some(dst) = dst else { return Ok(()) };
    let parent = dst.parent().ok_or_else(|| err("Destination"))?;
    require(
        fs2::available_space(parent)? >= reserve.saturating_add(end),
        "Espace insuffisant",
    )?;
    let mut t = tempfile::NamedTempFile::new_in(parent)?;
    pass(Some(t.as_file_mut()))?;
    t.as_file().sync_all()?;
    t.persist_noclobber(dst).map_err(|e| e.error)?;
    Ok(())
}
const MAGIC: &[u8] = b"ECLIPSE-RESCUE-1\n";
pub(crate) fn kit(create: bool, local: bool) -> R<Zeroizing<Vec<u8>>> {
    let p = path(&ask("Chemin du kit de secours")?)?;
    if create {
        guard::unlock(
            crate::authorization::Operation::RecoveryKit,
            "Créer un kit de secours",
        )?;
    }
    let pass = Zeroizing::new(crate::cockpit::shell::password("Phrase secrète · ")?);
    require(!pass.is_empty(), "Mot de passe vide")?;
    let mut h = vec![0; MAGIC.len() + 28];
    h[..MAGIC.len()].copy_from_slice(MAGIC);
    let mut payload = [0; 48];
    if create {
        require(
            pass.chars().count() >= 16
                && *pass == *Zeroizing::new(crate::cockpit::shell::password("Répéter · ")?),
            "Répéter la phrase secrète de 16 caractères minimum",
        )?;
        rand_bytes(&mut h[MAGIC.len()..])?;
    } else {
        let mut f = regular_input(&p)?;
        require(
            f.metadata()?.len() == h.len() as u64 + 48,
            "Valeur incorrecte · kit",
        )?;
        f.read_exact(&mut h)?;
        require(h.starts_with(MAGIC), "Valeur incorrecte · kit")?;
        f.read_exact(&mut payload)?;
    }
    let mut k = Zeroizing::new(vec![0; 32]);
    openssl::pkcs5::scrypt(
        pass.as_bytes(),
        &h[MAGIC.len()..MAGIC.len() + 16],
        65536,
        8,
        1,
        128 * MB,
        &mut k,
    )?;
    let iv = Some(&h[h.len() - 12..]);
    if create {
        let key = if local {
            guard::local_key(false)?
        } else {
            guard::key(false)?
        };
        let mut tag = [0; 16];
        let body = openssl::symm::encrypt_aead(Cipher::aes_256_gcm(), &k, iv, &h, &key, &mut tag)?;
        let mut tmp = tempfile::NamedTempFile::new_in(
            p.parent().ok_or_else(|| err("Destination invalide"))?,
        )?;
        tmp.write_all(&h)?;
        tmp.write_all(&body)?;
        tmp.write_all(&tag)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(p).map_err(|e| e.error)?;
        Ok(key)
    } else {
        Ok(Zeroizing::new(
            openssl::symm::decrypt_aead(
                Cipher::aes_256_gcm(),
                &k,
                iv,
                &h,
                &payload[..32],
                &payload[32..],
            )
            .map_err(|_| err("Valeur incorrecte · kit ou phrase secrète"))?,
        ))
    }
}
pub fn export() -> R {
    let choice = ask("1 Trousseau · 2 Kit de secours · 3 Créer un kit · 0 Retour")?;
    if choice == "3" {
        return audit::logged("rescue-kit", json!({}), || kit(true, false).map(drop));
    }
    if choice != "1" && choice != "2" {
        return Ok(());
    }
    let src = path(&ask("Source .ecl")?)?;
    let dst = path(&ask("Nouveau fichier .tar en clair")?)?;
    confirm("EXPORT")?;
    let key = if choice == "2" {
        kit(false, false)?
    } else {
        guard::unlock(
            crate::authorization::Operation::BackupExport,
            "Exporter l’archive en clair",
        )?;
        guard::key(false)?
    };
    crate::notices::track(
        "Export",
        audit::logged("infra-export", json!({}), || {
            decrypt(
                &src,
                &dst,
                &key,
                policy()?["reserve_mib"].as_u64().unwrap() * MB,
            )
        }),
    )
}

pub fn check_latest(p: &Profile) -> R<String> {
    let _lock = lock(&infra().join("vault"))?;
    crate::network::current(p)?;
    require(p.raw["role"] == "backup", "Profil de sauvegarde requis")?;
    let dir = infra().join("backups").join(&p.name).join(&p.tag);
    private(&dir)?;
    let paths = copies(&dir)?;
    let latest = paths.first().ok_or_else(|| err("Aucune copie"))?;
    crate::notices::track(
        "Vérification",
        verify_or_export(latest, None, &guard::key(false)?, 0),
    )?;
    Ok("Intégrité de la dernière archive vérifiée".into())
}

pub fn restore_test() -> R<String> {
    crate::notices::track("Essai de restauration", test_inner())
}
fn test_inner() -> R<String> {
    crate::work::progress(0, 4, "Création du témoin")?;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let mut witness = [0u8; 4096];
    rand_bytes(&mut witness)?;
    let mut key = Zeroizing::new([0u8; 32]);
    rand_bytes(&mut *key)?;
    let input = dir.join("temoin");
    fs::write(&input, witness)?;
    let mut tar = Command::new("/usr/bin/tar");
    tar.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(dir)
        .args(["-cf", "-", "temoin"]);
    crate::work::progress(1, 4, "Chiffrement")?;
    let archive = encrypt_archive(tar, dir, MB, 0, &*key, 1)?;
    let restored = dir.join("essai.tar");
    crate::work::progress(2, 4, "Déchiffrement")?;
    decrypt(Path::new(&archive), &restored, &*key, 0)?;
    crate::work::progress(3, 4, "Extraction et comparaison")?;
    let out = dir.join("restauration");
    fs::create_dir(&out)?;
    let mut extract = Command::new("/usr/bin/tar");
    extract
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&out)
        .arg("-xf")
        .arg(restored)
        .arg("temoin");
    capture(extract, &[], 15)?;
    require(
        fs::read(out.join("temoin"))? == witness,
        "Le contenu restauré diffère du témoin",
    )?;
    tmp.close()?;
    Ok("Restauration du fichier témoin réussie".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn size_forecast() {
        assert_eq!(estimate(&[]), None);
        assert_eq!(estimate(&[150, 105, 100, 98, 999999, 5]), Some(105));
    }
    #[test]
    fn read_previous_format() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("copy.ecl");
        let dst = d.path().join("result.tar");
        let mut bytes: Vec<u8> = vec![
            69, 67, 76, 53, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 38, 112, 181, 115, 172, 147, 167,
            59, 235, 51, 248, 230, 145, 185, 1, 25, 235, 185, 233, 191, 118, 246, 185, 175, 253,
            175, 34, 15, 239, 39, 73, 27, 200, 90, 149,
        ];
        let key: Vec<u8> = (0..32).collect();
        fs::write(&src, &bytes).unwrap();
        decrypt(&src, &dst, &key, 0).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"archive from Python");
        assert!(decrypt(&src, &dst, &key, 0).is_err());
        fs::remove_file(&dst).unwrap();
        bytes[19] ^= 1;
        fs::write(&src, &bytes).unwrap();
        assert!(decrypt(&src, &dst, &key, 0).is_err());
        assert!(!dst.exists());
    }
    #[test]
    fn policy_range() {
        assert!(validate("keep", &json!(0)).is_err());
        assert!(validate("cpu", &json!(101)).is_err());
        assert!(validate("keep", &json!(1)).is_ok());
    }
}

#[cfg(test)]
mod streaming {
    use super::*;
    fn source() -> Command {
        let mut cmd = Command::new("/usr/bin/head");
        cmd.args(["-c", "65537", "/dev/zero"]);
        cmd
    }
    #[test]
    fn encrypt_and_retain() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = [45; 32];
        let first = encrypt_archive(source(), dir, 100000, 0, &key, 1).unwrap();
        assert!(encrypt_archive(source(), dir, 4096, 0, &key, 1).is_err());
        assert!(Path::new(&first).exists());
        assert_eq!(capacity(dir, 65569).unwrap(), (0, false));
        verify_or_export(Path::new(&first), None, &key, 0).unwrap();
        assert!(verify_or_export(Path::new(&first), None, &[0; 32], 0).is_err());
        assert_eq!(dir.read_dir().unwrap().count(), 1);
        let new = encrypt_archive(source(), dir, 100000, 0, &key, 1).unwrap();
        assert!(!Path::new(&first).exists());
        let dest = dir.join("restore");
        decrypt(Path::new(&new), &dest, &key, 0).unwrap();
        assert_eq!(fs::read(dest).unwrap(), vec![0; 65537]);
    }
}
