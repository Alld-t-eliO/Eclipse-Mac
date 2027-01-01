use crate::{
    ask, audit,
    files::{copy_checked, inside, rename_new, verify_source},
    guard,
    support::*,
    term::*,
};
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
fn regular(p: &Path) -> R<fs::Metadata> {
    inside(p)?;
    let m = p.symlink_metadata()?;
    require(
        m.is_file(),
        "Sélectionner uniquement des fichiers ordinaires",
    )?;
    Ok(m)
}
pub(crate) fn excerpt(p: &Path) -> R<String> {
    regular(p)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    require(file.metadata()?.is_file(), "Fichier non ordinaire")?;
    let mut bytes = Vec::new();
    file.take(8192).read_to_end(&mut bytes)?;
    if bytes.contains(&0) {
        return Ok("Fichier binaire · aperçu masqué".into());
    }
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .take(12)
        .map(safe)
        .collect::<Vec<_>>()
        .join("\n"))
}
fn selected(input: &str, visible: &[&Path]) -> R<Vec<PathBuf>> {
    let mut files = Vec::new();
    for token in input.split_whitespace() {
        let path = token
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| visible.get(n))
            .ok_or_else(|| err("Numéro hors de la page"))?;
        if !files.iter().any(|p: &PathBuf| p.as_path() == *path) {
            files.push(path.to_path_buf());
        }
    }
    require(!files.is_empty(), "Sélection vide")?;
    Ok(files)
}
fn publish(folder: &Path, files: &[PathBuf], checked: &[fs::Metadata], dest: &Path) -> R {
    let temp = tempfile::Builder::new()
        .prefix(".eclipse-copy-")
        .tempdir_in(folder)?;
    require(
        !files.is_empty() && files.len() == checked.len(),
        "Sélection incomplète",
    )?;
    let mut chunk = vec![0; 65536];
    for (p, old) in files.iter().zip(checked) {
        let dst = temp
            .path()
            .join(p.file_name().ok_or_else(|| err("Nom absent"))?);
        copy_checked(p, old, &dst, &mut chunk)?;
    }
    for (p, old) in files.iter().zip(checked) {
        verify_source(old, &p.symlink_metadata()?)?;
    }
    crate::work::check()?;
    rename_new(temp.path(), dest)?;
    let _ = temp.keep();
    Ok(())
}
pub fn multiple(visible: &[&Path]) -> R {
    let input = ask("Numéros des fichiers de cette page, séparés par des espaces · 0 retour")?;
    if input == "0" {
        return Ok(());
    }
    let files = selected(&input, visible)?;
    let checked = files.iter().map(|p| regular(p)).collect::<R<Vec<_>>>()?;
    let size = checked
        .iter()
        .fold(0u64, |sum, m| sum.saturating_add(m.len()));
    for (p, m) in files.iter().zip(&checked) {
        ui_line!("{} · {} octets", safe(&p.to_string_lossy()), m.len());
    }
    ui_line!("{} fichier(s) · {} octets au total", files.len(), size);
    match select(&entries(&[
        ("p", "Aperçu de la sélection"),
        ("c", "Copier dans un nouveau dossier"),
        ("0", "Retour"),
    ]))?
    .as_str()
    {
        "p" => {
            let mut out = String::new();
            for p in &files {
                out.push_str(&format!(
                    "\n{}\n{}\n",
                    safe(&p.to_string_lossy()),
                    excerpt(p)?
                ));
            }
            page(&out)
        }
        "c" => {
            let dest = path(&ask("Chemin du nouveau dossier")?)?;
            inside(&dest)?;
            require(!dest.try_exists()?, "Destination existante")?;
            let parent = dest.parent().ok_or_else(|| err("Dossier parent absent"))?;
            ui_line!("Copier vers {}", safe(&dest.to_string_lossy()));
            confirm("COPY")?;
            guard::unlock(
                crate::authorization::Operation::Files,
                "Copier plusieurs fichiers",
            )?;
            audit::logged(
                "files",
                json!({"action":"copy","count":files.len(),"origin":"interactive"}),
                || {
                    inside(&dest)?;
                    for p in &files {
                        regular(p)?;
                    }
                    publish(parent, &files, &checked, &dest)
                },
            )
        }
        _ => Ok(()),
    }
}
#[cfg(test)]
mod batch_tests {
    use super::*;
    #[test]
    fn copy_without_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        let dest = tmp.path().join("out");
        fs::write(&a, b"aa").unwrap();
        fs::write(&b, b"bb").unwrap();
        assert!(selected("0", &[&a]).is_err());
        let files = selected("1 2 1", &[&a, &b]).unwrap();
        assert_eq!(files.len(), 2);
        let meta = vec![a.metadata().unwrap(), b.metadata().unwrap()];
        publish(tmp.path(), &files, &meta, &dest).unwrap();
        assert_eq!(fs::read(dest.join("b")).unwrap(), b"bb");
        assert!(publish(tmp.path(), &files, &meta, &dest).is_err());
        fs::write(&b, b"changed").unwrap();
        let bad = tmp.path().join("bad");
        assert!(publish(tmp.path(), &files, &meta, &bad).is_err());
        assert!(!bad.exists());
    }
}
