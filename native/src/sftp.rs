use crate::{files, network::folder, support::*, term::safe};
use std::{
    fs::{self, Metadata, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

pub struct Upload {
    source: PathBuf,
    expected: Metadata,
    directory: String,
    target: String,
}
impl Upload {
    pub fn prepare(src: &str, dst: &str, profile: &str) -> R<Self> {
        let source = path(src)?;
        files::inside(&source)?;
        let plan = Self::inspect(source, dst)?;
        let label = plan
            .source
            .to_str()
            .ok_or_else(|| err("Chemin non UTF-8"))?;
        require(
            safe(label) == label && safe(&plan.target) == plan.target,
            "Chemin trop long ou masqué pour la confirmation",
        )?;
        ui_line!(
            "{} · {} octets\n→ {} · {}",
            label,
            plan.expected.len(),
            profile,
            plan.target
        );
        confirm(profile)?;
        Ok(plan)
    }
    fn inspect(source: PathBuf, dst: &str) -> R<Self> {
        let expected = source.symlink_metadata()?;
        require(
            expected.is_file() && expected.nlink() == 1,
            "Choisir un fichier ordinaire sans liens",
        )?;
        let name = source
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| err("Nom incorrect"))?;
        let directory = folder(dst)?.to_owned();
        let target = format!("{directory}/{name}");
        folder(&target)?;
        Ok(Self {
            source,
            expected,
            directory,
            target,
        })
    }
    pub fn send(&self, mut cmd: Command, revalidate: impl FnOnce() -> R) -> R<String> {
        let tmp = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .prefix("eclipse-put-")
            .tempdir()?;
        let copy = tmp.path().join("payload");
        files::copy_checked(&self.source, &self.expected, &copy, &mut [0; 65536])?;
        let partial = format!(
            "{}/{}",
            self.directory,
            if self.target.ends_with("/.eclipse-part") {
                ".eclipse-part-2"
            } else {
                ".eclipse-part"
            }
        );
        let batch = format!(
            "mkdir {}\nput ./payload {partial}\nrename {partial} {}\n",
            self.directory, self.target
        );
        cmd.current_dir(tmp.path());
        revalidate()?;
        files::verify_source(&self.expected, &self.source.symlink_metadata()?)?;
        crate::work::check()?;
        capture(cmd, batch.as_bytes(), 3600).map_err(|e| {
            err(&format!(
                "{e} · vérifier le dossier distant et le fichier temporaire avant de réessayer"
            ))
        })?;
        Ok(self.target.clone())
    }
}
pub fn receive(
    mut cmd: Command,
    src: &str,
    dir: &Path,
    revalidate: impl FnOnce() -> R,
) -> R<String> {
    let src = folder(src)?;
    let name = src.rsplit('/').next().ok_or_else(|| err("Nom absent"))?;
    let tmp = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .prefix("eclipse-")
        .tempdir_in(dir)?;
    cmd.current_dir(tmp.path());
    capture(cmd, format!("get {src} ./payload\n").as_bytes(), 3600)?;
    let payload = tmp.path().join("payload");
    let meta = payload.symlink_metadata()?;
    require(
        meta.is_file() && meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() },
        "Fichier téléchargé non conforme",
    )?;
    fs::set_permissions(&payload, Permissions::from_mode(0o600))?;
    regular_input(&payload)?.sync_all()?;
    crate::work::check()?;
    revalidate()?;
    if name != "payload" {
        files::rename_new(&payload, &tmp.path().join(name))?;
    }
    Ok(tmp.keep().join(name).display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    fn local() -> Command {
        let mut c = Command::new("/usr/bin/sftp");
        c.env_clear().env("PATH", "/usr/bin:/bin").args([
            "-D",
            "/usr/libexec/sftp-server",
            "-b",
            "-",
        ]);
        c
    }
    #[test]
    fn refuses_changed_or_linked_source() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("test");
        fs::write(&file, b"first").unwrap();
        let plan = Upload::inspect(file.clone(), "/data").unwrap();
        fs::rename(&file, t.path().join("old")).unwrap();
        fs::write(&file, b"other").unwrap();
        assert!(plan.send(Command::new("/usr/bin/true"), || Ok(())).is_err());
        fs::hard_link(&file, t.path().join("second")).unwrap();
        assert!(Upload::inspect(file, "/data").is_err());
    }
    #[test]
    fn revoked_profile_discards_completed_download() {
        let t = tempfile::tempdir().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "cat >/dev/null; echo done > payload"]);
        let result = receive(cmd, "/data/report", t.path(), || Err(err("profil révoqué")));
        assert_eq!(result.unwrap_err().to_string(), "profil révoqué");
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
    }
    #[test]
    fn interrupted_receive_removes_partial() {
        let t = tempfile::tempdir().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "cat >/dev/null; echo partial > payload; exit 1"]);
        assert!(receive(cmd, "/data/report", t.path(), || Ok(())).is_err());
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn local_sftp_round_trip() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let src = root.join("sample");
        let remote = root.join("remote");
        fs::write(&src, b"fixture").unwrap();
        let plan = Upload::inspect(src, remote.to_str().unwrap()).unwrap();
        let target = plan.send(local(), || Ok(())).unwrap();
        assert_eq!(fs::read_dir(&remote).unwrap().count(), 1);
        assert!(plan.send(local(), || Ok(())).is_err());
        fs::set_permissions(&target, Permissions::from_mode(0o755)).unwrap();
        let result = receive(local(), &target, &root, || Ok(())).unwrap();
        assert_eq!(fs::read(&result).unwrap(), b"fixture");
        assert_eq!(fs::metadata(result).unwrap().mode() & 0o777, 0o600);
    }
}
