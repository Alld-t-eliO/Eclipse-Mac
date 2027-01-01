use crate::{support::*, term::safe};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

fn inventory(root: &Path) -> R<BTreeMap<PathBuf, Option<u64>>> {
    let mut files = BTreeMap::new();
    for entry in WalkDir::new(root).follow_root_links(false).min_depth(1) {
        let entry = entry?;
        require(files.len() < 50000, "Limite de 50 000 entrées par copie")?;
        let kind = entry.file_type();
        require(
            kind.is_dir() || kind.is_file(),
            "Lien ou fichier spécial dans la copie",
        )?;
        let name = entry
            .path()
            .strip_prefix(root)
            .map_err(|_| err("Chemin invalide"))?;
        files.insert(
            name.to_owned(),
            if kind.is_file() {
                Some(entry.metadata()?.len())
            } else {
                None
            },
        );
    }
    Ok(files)
}

fn identical(a: &Path, b: &Path, len: u64) -> R<bool> {
    let open = |p: &Path| -> R<_> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(p)?;
        let m = f.metadata()?;
        require(
            m.is_file() && m.len() == len,
            "Copie modifiée pendant la comparaison",
        )?;
        Ok(f)
    };
    let (mut before, mut after) = (open(a)?, open(b)?);
    let mut left = len;
    let mut buffers = [0u8; 65536];
    let (x, y) = buffers.split_at_mut(32768);
    while left > 0 {
        let n = left.min(x.len() as u64) as usize;
        before.read_exact(&mut x[..n])?;
        after.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

fn diff(a: &Path, b: &Path) -> R<String> {
    private_existing(a)?;
    private_existing(b)?;
    let mut old = inventory(a)?;
    let new = inventory(b)?;
    let mut counts = [0usize; 3];
    let mut lines = Vec::new();
    let mut note = |i: usize, path: &Path| {
        counts[i] += 1;
        if lines.len() < 1000 {
            lines.push(format!(
                "{} · {}",
                ["Ajout", "Modification", "Suppression"][i],
                safe(&path.to_string_lossy())
            ))
        }
    };
    for (p, size) in new {
        match old.remove(&p) {
            None => note(0, &p),
            Some(was) if was != size => note(1, &p),
            Some(Some(n)) if !identical(&a.join(&p), &b.join(&p), n)? => note(1, &p),
            _ => {}
        }
    }
    for p in old.keys() {
        note(2, p);
    }
    let [added, changed, removed] = counts;
    Ok(format!("{added} ajout(s) · {changed} modification(s) · {removed} suppression(s)\nDétail limité à 1 000 entrées\n{}",lines.join("\n")))
}
fn private_existing(p: &Path) -> R {
    require(
        p.symlink_metadata()?.is_dir() && p.canonicalize()? == p,
        "Dossier de copie invalide",
    )
}
pub fn open(root: &Path) -> R {
    if !root.try_exists()? {
        return Err(err("Créer d’abord deux copies locales"));
    }
    private_existing(root)?;
    let mut dirs = Vec::new();
    for e in fs::read_dir(root)? {
        let e = e?;
        if e.file_type()?.is_dir() && e.file_name().to_string_lossy().starts_with("snapshot-") {
            dirs.push(e.path());
        }
    }
    require(dirs.len() >= 2, "Deux copies locales sont nécessaires")?;
    dirs.sort_unstable_by(|a, b| b.cmp(a));
    for (i, p) in dirs.iter().enumerate() {
        ui_line!(
            "{} · {}",
            i + 1,
            safe(&p.file_name().unwrap().to_string_lossy())
        );
    }
    let input = crate::ask("Numéros de référence puis de comparaison (ex. 2 1) · 0 retour")?;
    if input == "0" {
        return Ok(());
    }
    let ids: Vec<_> = input
        .split_whitespace()
        .map(|x| {
            x.parse::<usize>()
                .ok()
                .and_then(|i| i.checked_sub(1))
                .and_then(|i| dirs.get(i))
                .ok_or_else(|| err("Numéro inconnu"))
        })
        .collect::<R<_>>()?;
    require(
        ids.len() == 2 && ids[0] != ids[1],
        "Choisir deux copies différentes",
    )?;
    let stage = tempfile::Builder::new()
        .prefix("eclipse-compare-")
        .tempdir()?;
    let mut paths = Vec::new();
    let mut key = None;
    for src in ids {
        private_existing(src)?;
        if src.join(crate::local_backup::CONTENT).try_exists()? {
            if key.is_none() {
                crate::guard::unlock(
                    crate::authorization::Operation::BackupRead,
                    "Comparer les copies locales",
                )?;
                key = Some(crate::guard::local_key(false)?);
            }
            let dest = stage.path().join(paths.len().to_string());
            fs::create_dir(&dest)?;
            crate::files::materialize(src, &dest, key.as_ref().unwrap())?;
            paths.push(dest);
        } else {
            paths.push(src.clone());
        }
    }
    let report = diff(&paths[0], &paths[1])?;
    stage.close()?;
    page(&report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equal_size_changes_and_links() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let a = root.join("a");
        let b = root.join("b");
        for p in [&a, &b] {
            fs::create_dir(p).unwrap();
            fs::write(p.join("same"), b"x").unwrap();
        }
        fs::write(a.join("changed"), b"x").unwrap();
        fs::write(b.join("changed"), b"y").unwrap();
        fs::write(a.join("gone"), b"x").unwrap();
        fs::write(b.join("new"), b"y").unwrap();
        let result = diff(&a, &b).unwrap();
        assert!(result.contains("1 ajout(s) · 1 modification(s) · 1 suppression(s)"));
        std::os::unix::fs::symlink(&a, b.join("link")).unwrap();
        assert!(diff(&a, &b).is_err());
    }
}
