use crate::{
    ask, audit, guard, local_backup,
    state::{self, app, home, location},
    support::*,
    term::*,
};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Seek, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use walkdir::WalkDir;
use zeroize::Zeroizing;
pub fn recovery() -> PathBuf {
    location("ECLIPSE_RECOVERY_HOME", app().join("recovery"))
}
pub fn notes() -> R {
    page("Bloc-notes privé · ouvre Eclipse → Bloc-notes pour consulter ou importer tes anciennes notes. La console ne lit et n’écrit plus de notes en clair.")
}
pub fn fresh(p: &Path) -> R<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(p)
}
pub(crate) fn verify_source(old: &fs::Metadata, current: &fs::Metadata) -> R {
    require(
        old.dev() == current.dev()
            && old.ino() == current.ino()
            && old.mode() == current.mode()
            && old.len() == current.len()
            && old.mtime() == current.mtime()
            && old.mtime_nsec() == current.mtime_nsec()
            && old.ctime() == current.ctime()
            && old.ctime_nsec() == current.ctime_nsec(),
        "Source modifiée, recommencer l’opération",
    )
}
pub(crate) fn copy_checked(src: &Path, old: &fs::Metadata, dst: &Path, chunk: &mut [u8]) -> R {
    require(
        old.is_file() && !chunk.is_empty(),
        "Fichier ordinaire requis",
    )?;
    let mut input = regular_input(src)?;
    verify_source(old, &input.metadata()?)?;
    let mut target = fresh(dst)?;
    let mut left = old.len();
    while left > 0 {
        crate::work::check()?;
        let n = left.min(chunk.len() as u64) as usize;
        input.read_exact(&mut chunk[..n])?;
        target.write_all(&chunk[..n])?;
        left -= n as u64;
    }
    target.sync_all()?;
    verify_source(old, &input.metadata()?)?;
    verify_source(old, &src.symlink_metadata()?)
}
fn copy_new(src: &Path, dst: &Path, expected: &fs::Metadata) -> R {
    let parent = dst.parent().ok_or_else(|| err("Destination"))?;
    require(
        !parent.canonicalize()?.starts_with(src.canonicalize()?),
        "Les chemins se chevauchent",
    )?;
    let temp = tempfile::Builder::new()
        .prefix(".eclipse-copy-")
        .tempdir_in(parent)?;
    let content = temp.path().join("content");
    copy_tree(src, &content)?;
    verify_source(expected, &src.symlink_metadata()?)?;
    crate::work::check()?;
    rename_new(&content, dst)
}
fn copy_tree(src: &Path, dst: &Path) -> R {
    let initial = src.symlink_metadata()?;
    require(!initial.is_symlink(), "Source liée")?;
    let src = src.canonicalize()?;
    let parent = dst
        .parent()
        .ok_or_else(|| err("Destination"))?
        .canonicalize()?;
    require(
        !parent.starts_with(&src) && !dst.try_exists()?,
        "Les chemins se chevauchent",
    )?;
    let mut chunk = vec![0; 65536];
    let mut dirs: Vec<(PathBuf, fs::Metadata)> = Vec::new();
    for e in WalkDir::new(&src).follow_root_links(false) {
        crate::work::check()?;
        let e = e?;
        let rel = e
            .path()
            .strip_prefix(&src)
            .map_err(|_| err("Valeur incorrecte · chemin"))?;
        let out = if rel.as_os_str().is_empty() {
            dst.to_owned()
        } else {
            dst.join(rel)
        };
        while dirs.len() > e.depth() {
            let (path, meta) = dirs.pop().unwrap();
            verify_source(&meta, &path.symlink_metadata()?)?;
        }
        let meta = e.path().symlink_metadata()?;
        if e.depth() == 0 {
            verify_source(&initial, &meta)?;
        }
        require(meta.file_type() == e.file_type(), "Type de fichier modifié")?;
        if meta.is_dir() {
            fs::create_dir(&out)?;
            dirs.push((e.into_path(), meta));
        } else {
            copy_checked(e.path(), &meta, &out, &mut chunk)?;
        }
    }
    for (path, meta) in dirs {
        verify_source(&meta, &path.symlink_metadata()?)?;
    }
    Ok(())
}
pub fn snapshot() -> R<String> {
    crate::notices::track("Copie locale", snapshot_inner())
}
fn snapshot_inner() -> R<String> {
    let root = recovery();
    private(&root)?;
    let dir = tempfile::Builder::new()
        .prefix(".partial-")
        .tempdir_in(&root)?;
    let journal = home().join(".local/state/eclipse/audit.jsonl");
    let mut sources = vec![
        crate::tasks::scripts(),
        journal.clone(),
        app().join("favorites.json"),
        app().join("preferences.json"),
        app().join("ui-profiles.json"),
        crate::tasks::jobs(),
        state::infra().join("profiles.json"),
        state::infra().join("limits.json"),
    ];
    let mut existing = Vec::new();
    for p in sources.drain(..) {
        require(!p.is_symlink(), "Données liées")?;
        if p.try_exists()? {
            existing.push(p);
        }
    }
    require(!existing.is_empty(), "Aucune donnée à sauvegarder")?;
    crate::work::check()?;
    let key = guard::local_key(true)?;
    let raw = pack(&existing, true, Some(&journal))?;
    local_backup::seal(&raw[..], &dir.path().join(local_backup::CONTENT), &key)?;
    let out = root.join(format!(
        "snapshot-{}",
        jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S-%9f")
    ));
    crate::work::progress(1, 1, "Finalisation")?;
    rename_new(dir.path(), &out)?;
    let _ = dir.keep();
    File::open(&root)?.sync_all()?;
    Ok(out.display().to_string())
}
const MAGIC: &[u8] = b"ECLIPSE-AESGCM-SCRYPT-V2\n";
const MAX: u64 = 256 * 1024 * 1024;
fn archive_key(pass: &str, salt: &[u8]) -> R<Zeroizing<Vec<u8>>> {
    let mut k = Zeroizing::new(vec![0; 32]);
    openssl::pkcs5::scrypt(
        pass.as_bytes(),
        salt,
        32768,
        8,
        1,
        128 * 1024 * 1024,
        &mut k,
    )?;
    Ok(k)
}
fn archive_name(name: &str) -> R {
    let path = Path::new(name);
    require(
        !name.is_empty()
            && path.components().count() <= 64
            && path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            && !name.contains('\\')
            && !name.chars().any(char::is_control),
        "Nom d’archive refusé",
    )
}
pub(crate) fn pack(
    sources: &[PathBuf],
    include_root: bool,
    journal: Option<&Path>,
) -> R<Zeroizing<Vec<u8>>> {
    use zip::write::SimpleFileOptions;
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut left = MAX;
    let mut count = 0;
    for (i, src) in sources.iter().enumerate() {
        crate::work::progress(i, sources.len(), "Préparation de la copie")?;
        let mut add = || -> R {
            require(!src.is_symlink(), "Source liée")?;
            let base = if include_root {
                src.parent().ok_or_else(|| err("Source invalide"))?
            } else {
                src
            };
            for entry in WalkDir::new(src)
                .follow_root_links(false)
                .min_depth(usize::from(!include_root))
            {
                crate::work::check()?;
                let e = entry?;
                count += 1;
                require(
                    count <= 20000 && !e.file_type().is_symlink(),
                    "Lien ou plus de 20 000 entrées",
                )?;
                let name = e
                    .path()
                    .strip_prefix(base)
                    .map_err(|_| err("Source invalide"))?
                    .to_str()
                    .ok_or_else(|| err("Nom non UTF-8"))?;
                archive_name(name)?;
                if e.file_type().is_dir() {
                    w.add_directory(name, SimpleFileOptions::default())?;
                } else {
                    require(e.file_type().is_file(), "Fichier spécial")?;
                    let f = regular_input(e.path())?;
                    let before = f.metadata()?;
                    require(before.len() <= left, "Limite de 256 Mio")?;
                    w.start_file(name, SimpleFileOptions::default())?;
                    let mut reader = f.take(before.len());
                    let copied = std::io::copy(&mut reader, &mut w)?;
                    require(copied == before.len(), "Fichier tronqué")?;
                    verify_source(&before, &reader.get_ref().metadata()?)?;
                    verify_source(&before, &e.path().symlink_metadata()?)?;
                    left -= copied;
                }
            }
            Ok(())
        };
        if journal == Some(src.as_path()) {
            audit::copy_segment(add)?;
        } else {
            add()?;
        }
    }
    let raw = Zeroizing::new(w.finish()?.into_inner());
    require(
        raw.len() <= MAX as usize + 4000000,
        "Archive trop volumineuse",
    )?;
    Ok(raw)
}
fn archive(src: &Path, dst: &Path) -> R {
    let buf = pack(&[src.to_owned()], false, None)?;
    let pass = Zeroizing::new(crate::cockpit::shell::password(
        "Phrase secrète de l’archive: ",
    )?);
    require(
        pass.chars().count() >= 16
            && *pass == *Zeroizing::new(crate::cockpit::shell::password("Répéter · ")?),
        "Saisir deux fois la même phrase de 16 caractères minimum",
    )?;
    let mut seed = [0u8; 28];
    openssl::rand::rand_bytes(&mut seed)?;
    let k = archive_key(&pass, &seed[..16])?;
    let mut f = tempfile::NamedTempFile::new_in(dst.parent().ok_or_else(|| err("Chemin"))?)?;
    encrypt_zip(&buf, &k, &seed, &mut f)?;
    f.as_file().sync_all()?;
    let original = f.as_file().metadata()?;
    f.as_file_mut().rewind()?;
    let actual = header(f.as_file_mut())?;
    require(actual == seed, "Entête incorrect")?;
    decrypt_zip(f.as_file_mut(), &k, &seed, original.len(), Some(&buf))?;
    verify_source(&original, &f.path().symlink_metadata()?)?;
    f.persist_noclobber(dst).map_err(|e| e.error)?;
    Ok(())
}
// Keep the V2 wire format without allocating a second archive-sized buffer.
fn encrypt_zip(buf: &[u8], key: &[u8], seed: &[u8; 28], mut output: impl Write) -> R {
    use openssl::symm::{Cipher, Crypter, Mode};
    let mut cipher = Crypter::new(Cipher::aes_256_gcm(), Mode::Encrypt, key, Some(&seed[16..]))?;
    cipher.aad_update(MAGIC)?;
    output.write_all(MAGIC)?;
    output.write_all(seed)?;
    let mut block = vec![0; 65552];
    for chunk in buf.chunks(65536) {
        let n = cipher.update(chunk, &mut block)?;
        output.write_all(&block[..n])?;
    }
    let n = cipher.finalize(&mut block)?;
    output.write_all(&block[..n])?;
    let mut tag = [0; 16];
    cipher.get_tag(&mut tag)?;
    output.write_all(&tag)?;
    Ok(())
}
fn header(input: &mut impl Read) -> R<[u8; 28]> {
    let mut magic = [0; MAGIC.len()];
    input.read_exact(&mut magic)?;
    require(magic == MAGIC, "Entête incorrect")?;
    let mut seed = [0; 28];
    input.read_exact(&mut seed)?;
    Ok(seed)
}
// Never expose output until the full tag and length have been verified.
fn decrypt_zip(
    input: &mut impl Read,
    key: &[u8],
    seed: &[u8; 28],
    size: u64,
    expected: Option<&[u8]>,
) -> R<Zeroizing<Vec<u8>>> {
    use openssl::symm::{Cipher, Crypter, Mode};
    require(
        (MAGIC.len() as u64 + 44..=MAX + 4194304).contains(&size),
        "Taille incorrecte",
    )?;
    let length = size as usize - MAGIC.len() - 44;
    require(
        expected.is_none_or(|v| v.len() == length),
        "Taille incohérente",
    )?;
    let mut output = Zeroizing::new(Vec::with_capacity(if expected.is_some() {
        0
    } else {
        length
    }));
    let mut cipher = Crypter::new(Cipher::aes_256_gcm(), Mode::Decrypt, key, Some(&seed[16..]))?;
    cipher.aad_update(MAGIC)?;
    let mut chunk = vec![0; 65536];
    let mut clear = Zeroizing::new(vec![0; 65552]);
    let mut same = true;
    for start in (0..length).step_by(chunk.len()) {
        let n = (length - start).min(chunk.len());
        input.read_exact(&mut chunk[..n])?;
        require(
            cipher.update(&chunk[..n], &mut clear)? == n,
            "Bloc GCM incomplet",
        )?;
        if let Some(bytes) = expected {
            same &= openssl::memcmp::eq(&clear[..n], &bytes[start..start + n]);
        } else {
            output.extend_from_slice(&clear[..n]);
        }
    }
    let mut tag = [0; 16];
    input.read_exact(&mut tag)?;
    cipher.set_tag(&tag)?;
    require(
        matches!(cipher.finalize(&mut clear), Ok(0)) && same && input.read(&mut chunk[..1])? == 0,
        "Échec de l’authentification",
    )?;
    Ok(output)
}
fn extract(raw: &[u8], dst: &Path) -> R {
    let mut z = zip::ZipArchive::new(Cursor::new(raw))?;
    require(z.len() <= 20000, "Trop de fichiers")?;
    let mut left = MAX;
    for i in 0..z.len() {
        let mut item = z.by_index(i)?;
        let relative = item
            .enclosed_name()
            .ok_or_else(|| err("Archive non sûre"))?;
        archive_name(&item.name()?)?;
        require(item.size() <= left, "Entrée d’archive trop volumineuse")?;
        let path = dst.join(relative);
        require(
            !item.is_symlink() && path.starts_with(dst),
            "Lien ou sortie du dossier",
        )?;
        if item.is_dir() {
            fs::create_dir_all(path)?;
            continue;
        }
        fs::create_dir_all(path.parent().unwrap())?;
        let mut f = fresh(&path)?;
        let n = std::io::copy(&mut (&mut item).take(left + 1), &mut f)?;
        require(n == item.size() && n <= left, "Taille incohérente")?;
        f.sync_all()?;
        left -= n;
    }
    Ok(())
}
pub fn materialize(src: &Path, dst: &Path, key: &[u8]) -> R {
    let sealed = src.join(local_backup::CONTENT);
    require(
        sealed.symlink_metadata()?.len() <= MAX + 4194304,
        "Copie trop volumineuse",
    )?;
    let stage = tempfile::Builder::new().prefix("eclipse-open-").tempdir()?;
    let zip = stage.path().join("archive");
    local_backup::open(&sealed, Some(&zip), key)?;
    let raw = Zeroizing::new(fs::read(&zip)?);
    stage.close()?;
    extract(&raw, dst)
}
pub fn snapshot_test() -> R<String> {
    let t = tempfile::tempdir()?;
    let root = t.path().canonicalize()?;
    let sample = root.join("sample");
    let restored = root.join("out");
    fs::create_dir(&restored)?;
    let mut key = Zeroizing::new([0u8; 32]);
    openssl::rand::rand_bytes(&mut key[..])?;
    fs::write(&sample, b"local fixture")?;
    let raw = pack(&[sample], true, None)?;
    local_backup::seal(&raw[..], &root.join(local_backup::CONTENT), &key[..])?;
    materialize(&root, &restored, &key[..])?;
    require(
        fs::read(restored.join("sample"))? == b"local fixture",
        "Restauration incorrecte",
    )?;
    Ok("Copie chiffrée vérifiée".into())
}
fn restore(src: &Path, dst: &Path) -> R<String> {
    let tmp = tempfile::Builder::new()
        .prefix(".partial-restore-")
        .tempdir_in(dst)?;
    let initial = src.symlink_metadata()?;
    require(!initial.is_symlink(), "Source liée")?;
    if src.is_dir() {
        let target = tmp.path().join("snapshot");
        if src.join(local_backup::CONTENT).try_exists()? {
            fs::create_dir(&target)?;
            let key = match ask("1 Trousseau · 2 Kit local")?.as_str() {
                "1" => guard::local_key(false)?,
                "2" => crate::vault::kit(false, true)?,
                _ => return Err(err("Annulé")),
            };
            materialize(src, &target, &key)?;
        } else {
            copy_tree(src, &target)?;
        }
    } else {
        require(src.is_file(), "Choisir un fichier")?;
        let mut input = regular_input(src)?;
        verify_source(&initial, &input.metadata()?)?;
        require(initial.len() <= MAX + 4194304, "Archive trop volumineuse")?;
        let mut prefix = [0; MAGIC.len()];
        if initial.len() >= MAGIC.len() as u64 {
            input.read_exact(&mut prefix)?;
        }
        input.rewind()?;
        if prefix == MAGIC {
            let seed = header(&mut input)?;
            let pass = Zeroizing::new(crate::cockpit::shell::password("Phrase secrète · ")?);
            let k = archive_key(&pass, &seed[..16])?;
            let raw = decrypt_zip(&mut input, &k, &seed, initial.len(), None)?;
            verify_source(&initial, &src.symlink_metadata()?)?;
            extract(&raw, tmp.path())?;
        } else {
            let mut data = Zeroizing::new(Vec::with_capacity(initial.len() as usize));
            input.take(initial.len() + 1).read_to_end(&mut data)?;
            require(data.len() as u64 == initial.len(), "Taille incohérente")?;
            verify_source(&initial, &src.symlink_metadata()?)?;
            extract(&data, tmp.path())?;
        }
    }
    let out = dst.join(format!(
        "restored-{}",
        jiff::Timestamp::now().as_nanosecond()
    ));
    rename_new(tmp.path(), &out)?;
    let _ = tmp.keep();
    File::open(dst)?.sync_all()?;
    Ok(out.display().to_string())
}
pub fn recover() -> R {
    match ask("1 Copie · 2 Chiffrer un dossier · 3 Restaurer dans un nouveau dossier · 0 Retour")?
        .as_str()
    {
        "1" => page(&audit::interactive("snapshot", snapshot)?),
        op @ ("2" | "3") => {
            let src = path(&ask("Source")?)?;
            let dst = path(&ask(if op == "2" {
                "Chemin de la nouvelle archive"
            } else {
                "Dossier de destination"
            })?)?;
            require(!src.is_symlink(), "Liens interdits")?;
            guard::unlock(crate::authorization::Operation::Restore, "Récupération")?;
            if op == "2" {
                require(src.is_dir(), "Dossier requis")?;
                audit::interactive("archive", || archive(&src, &dst))
            } else {
                page(&audit::interactive("restore", || {
                    crate::notices::track("Restauration", restore(&src, &dst))
                })?)
            }
        }
        _ => Ok(()),
    }
}
fn permitted(relative: &Path) -> bool {
    let folded = relative.to_string_lossy().to_ascii_lowercase();
    let path = Path::new(&folded);
    !relative.as_os_str().is_empty()
        && relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        && [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/gh",
            ".local/state/eclipse",
            ".local/share/eclipse-native",
            "library/application support/eclipse",
            "library/keychains",
        ]
        .iter()
        .all(|protected| !path.starts_with(protected) && !Path::new(protected).starts_with(path))
}
pub(crate) fn inside(p: &Path) -> R {
    let root = home().canonicalize()?;
    require(
        p.strip_prefix(&root).is_ok_and(permitted)
            && !p.is_symlink()
            && p.parent()
                .is_some_and(|x| x.canonicalize().is_ok_and(|v| v == x)),
        "Utiliser un chemin dans HOME hors dossiers protégés",
    )
}
pub fn manage() -> R {
    let op=ask("p Aperçu · s Recherche · w Écrire · e Modifier une ligne · d Nouveau dossier · c Copier · m Déplacer · t Corbeille · o Ouvrir · 0 Retour")?;
    if op == "0" {
        return Ok(());
    }
    let src = path(&ask("Chemin")?)?;
    inside(&src)?;
    let initial = match op.as_str() {
        "c" | "m" | "t" | "o" | "e" => Some(src.symlink_metadata()?),
        _ => None,
    };
    let recheck = || -> R {
        inside(&src)?;
        if let Some(old) = &initial {
            verify_source(old, &src.symlink_metadata()?)?;
        }
        Ok(())
    };
    match op.as_str() {
        "p" => return page(&String::from_utf8_lossy(&state::bytes(&src)?)),
        "s" => {
            let q = ask("Nom du fichier")?.to_lowercase();
            return page(
                &WalkDir::new(&src)
                    .follow_root_links(false)
                    .into_iter()
                    .take(10000)
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().to_lowercase().contains(&q))
                    .take(300)
                    .map(|e| e.path().display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
        "o" => {
            confirm("OPEN")?;
            recheck()?;
            return run("/usr/bin/open", &[src.to_str().unwrap()]).map(drop);
        }
        _ => {}
    }
    let dst = match op.as_str() {
        "c" | "m" => path(&ask("Nouvelle destination")?)?,
        "t" => home()
            .join(".Trash")
            .join(src.file_name().ok_or_else(|| err("Nom"))?),
        _ => src.clone(),
    };
    inside(&dst)?;
    if op != "e" {
        require(!dst.try_exists()?, "La destination existe déjà")?;
    }
    let old = if op == "e" {
        state::bytes(&src)?
    } else {
        vec![]
    };
    let mut body = String::new();
    if op == "w" {
        body = ask("Texte")?;
    } else if op == "e" {
        let s = std::str::from_utf8(&old).map_err(|_| err("Not UTF-8"))?;
        let mut lines: Vec<_> = s.split('\n').map(String::from).collect();
        let n = ask("Numéro de ligne")?
            .parse::<usize>()
            .map_err(|_| err("Line"))?;
        require(n > 0 && n <= lines.len(), "Numéro de ligne hors limites")?;
        lines[n - 1] = ask("Remplacement")?;
        body = lines.join("\n");
    }
    ui_line!(
        "{} → {}",
        safe(&src.display().to_string()),
        safe(&dst.display().to_string())
    );
    confirm("APPLY")?;
    guard::unlock(
        crate::authorization::Operation::Files,
        "Modifier les fichiers locaux",
    )?;
    audit::logged("files", json!({"action":op,"origin":"interactive"}), || {
        recheck()?;
        inside(&dst)?;
        match op.as_str() {
            "w" => fresh(&src)?.write_all(body.as_bytes()),
            "d" => fs::create_dir(&src),
            "c" => copy_new(
                &src,
                &dst,
                initial.as_ref().ok_or_else(|| err("Source absente"))?,
            ),
            "m" | "t" => rename_new(&src, &dst),
            "e" => {
                require(state::bytes(&src)? == old, "Fichier modifié")?;
                let b = recovery().join(format!("edit-{}", jiff::Timestamp::now().as_nanosecond()));
                private(&recovery())?;
                local_backup::seal(&old[..], &b.with_extension("els"), &guard::local_key(true)?)?;
                write(&src, body.as_bytes())
            }
            _ => Err(err("Opération inconnue")),
        }
    })
}
pub fn rename_new(src: &Path, dst: &Path) -> R {
    use std::os::unix::ffi::OsStrExt;
    let a = std::ffi::CString::new(src.as_os_str().as_bytes())?;
    let b = std::ffi::CString::new(dst.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    let status = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
pub fn cache() -> R {
    let root = home().canonicalize()?.join("Library/Caches");
    private(&root)?;
    let name = ask("Nom du cache à déplacer vers la corbeille")?;
    require(
        !name.is_empty() && !matches!(name.as_str(), "." | "..") && !name.contains('/'),
        "Valeur incorrecte · cache",
    )?;
    let dir = root.join(&name);
    let m = dir.symlink_metadata()?;
    require(m.is_dir(), "Choisir un dossier")?;
    let trash = home().join(".Trash");
    private(&trash)?;
    confirm(&name)?;
    guard::unlock(
        crate::authorization::Operation::Files,
        "Déplacer le cache dans la corbeille",
    )?;
    audit::interactive("cache", || {
        private(&root)?;
        let after = dir.symlink_metadata()?;
        require(
            m.dev() == after.dev() && m.ino() == after.ino(),
            "Cible modifiée",
        )?;
        rename_new(
            &dir,
            &trash.join(format!(
                "cache-{}-{name}",
                jiff::Timestamp::now().as_second()
            )),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v2_compatibility() {
        let mut data = Vec::new();
        let body = vec![77; 131073];
        let key = [32; 32];
        let seed = [7; 28];
        encrypt_zip(&body, &key, &seed, &mut data).unwrap();
        let payload = data.strip_prefix(MAGIC).unwrap();
        let end = payload.len() - 16;
        let clear = openssl::symm::decrypt_aead(
            openssl::symm::Cipher::aes_256_gcm(),
            &key,
            Some(&payload[16..28]),
            MAGIC,
            &payload[28..end],
            &payload[end..],
        )
        .unwrap();
        assert_eq!(clear, body);
        let read = |data: &[u8], key: &[u8]| {
            let mut r = Cursor::new(data);
            let seed = header(&mut r)?;
            decrypt_zip(&mut r, key, &seed, data.len() as u64, None)
        };
        assert_eq!(*read(&data, &key).unwrap(), body);
        assert!(read(&data, &[0; 32]).is_err());
        assert!(read(&data[..data.len() - 1], &key).is_err());
        data[80] ^= 1;
        assert!(read(&data, &key).is_err());
    }
    #[test]
    fn v2_memory() -> R {
        let mb = match std::env::var("ECLIPSE_FIXTURE_MB").as_deref() {
            Ok("16") => 16,
            Ok("32") => 32,
            _ => 1,
        };
        let body = Zeroizing::new(vec![77; mb * 1024 * 1024]);
        let key = [32; 32];
        let seed = [7; 28];
        let mut f = tempfile::tempfile()?;
        encrypt_zip(&body, &key, &seed, &mut f)?;
        f.sync_all()?;
        f.rewind()?;
        if std::env::var_os("ECLIPSE_FIXTURE_LEGACY").is_some() {
            let mut data = Zeroizing::new(Vec::with_capacity(f.metadata()?.len() as usize));
            f.read_to_end(&mut data)?;
            let end = data.len() - 16;
            let raw = Zeroizing::new(openssl::symm::decrypt_aead(
                openssl::symm::Cipher::aes_256_gcm(),
                &key,
                Some(&seed[16..]),
                MAGIC,
                &data[MAGIC.len() + 28..end],
                &data[end..],
            )?);
            assert_eq!(raw, body);
        } else {
            let size = f.metadata()?.len();
            assert_eq!(header(&mut f)?, seed);
            decrypt_zip(&mut f, &key, &seed, size, Some(&body))?;
        }
        Ok(())
    }
    #[test]
    fn archive_paths() {
        let dir = tempfile::tempdir().unwrap();
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file("../outside", zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"test").unwrap();
        let data = z.finish().unwrap().into_inner();
        assert!(extract(&data, dir.path()).is_err());
    }
    #[test]
    fn archive_limits_and_regular_files() {
        for name in ["dir/ok.txt", "dir/../confused", "odd\\path", "line\nbreak"] {
            let dir = tempfile::tempdir().unwrap();
            let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
            z.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b"ok").unwrap();
            let data = z.finish().unwrap().into_inner();
            let result = extract(&data, dir.path());
            if name == "dir/ok.txt" {
                result.unwrap();
                assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"ok");
            } else {
                assert!(result.is_err(), "{name:?}");
            }
        }
    }
    #[test]
    fn copy_is_published_only_on_success() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let b = t.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::write(a.join("data"), b"hello").unwrap();
        std::os::unix::fs::symlink("data", a.join("link")).unwrap();
        assert!(copy_new(&a, &b, &a.metadata().unwrap()).is_err());
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 1);
        fs::remove_file(a.join("link")).unwrap();
        let meta = a.metadata().unwrap();
        copy_new(&a, &b, &meta).unwrap();
        assert!(copy_new(&a, &b, &meta).is_err());
        assert_eq!(fs::read(b.join("data")).unwrap(), b"hello");
        assert!(copy_new(&a, &a.join("sub"), &meta).is_err());
    }
    #[test]
    fn replaced_file_is_rejected() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        fs::write(&a, b"hello").unwrap();
        let old = a.metadata().unwrap();
        fs::rename(&a, t.path().join("old")).unwrap();
        fs::write(&a, b"other").unwrap();
        let out = t.path().join("copy");
        assert!(copy_checked(&a, &old, &out, &mut [0; 16]).is_err());
        assert!(!out.exists());
    }
    #[test]
    fn protected_locations_and_parents() {
        for denied in [
            "",
            ".SSH/id",
            ".local",
            "Library/Application Support",
            "Library/Keychains/login",
            ".local/share/eclipse-native/bin/eclipse",
            "../another",
        ] {
            assert!(!permitted(Path::new(denied)));
        }
        for allowed in [
            ".ssh-example",
            "Library/Caches",
            "Documents/.ssh",
            "Documents/file",
        ] {
            assert!(permitted(Path::new(allowed)));
        }
    }
    #[test]
    fn safe_move() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, b"first").unwrap();
        fs::write(&b, b"second").unwrap();
        assert!(rename_new(&a, &b).is_err());
        assert_eq!(fs::read(b).unwrap(), b"second");
    }
}
