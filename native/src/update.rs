use crate::{
    audit, guard,
    state::{self, home},
    support::*,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};
pub fn verify(file: &Path, signature: &Path, signers: &Path) -> R<Vec<u8>> {
    use std::io::Read;
    let trusted = regular_input(signers)?;
    let m = trusted.metadata()?;
    require(
        m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0 && m.nlink() == 1,
        "Registre de confiance invalide",
    )?;
    let snapshot = |file: fs::File, limit: u64| -> R<tempfile::NamedTempFile> {
        let mut copy = tempfile::NamedTempFile::new()?;
        let n = std::io::copy(&mut file.take(limit + 1), copy.as_file_mut())?;
        require(
            n > 0 && n <= limit,
            "Taille du fichier de signature ou du registre invalide",
        )?;
        Ok(copy)
    };
    let trusted = snapshot(trusted, 1024 * 1024)?;
    let signature = snapshot(regular_input(signature)?, 64 * 1024)?;
    let mut bytes = Vec::new();
    let max = 128 * 1024 * 1024;
    regular_input(file)?.take(max + 1).read_to_end(&mut bytes)?;
    require(
        !bytes.is_empty() && bytes.len() as u64 <= max,
        "Taille du binaire invalide",
    )?;
    let mut child = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(trusted.path())
        .args(["-I", "eclipse", "-n", "eclipse-release-v1", "-s"])
        .arg(signature.path())
        .env_clear()
        .stderr(Stdio::null())
        .stdin(Stdio::piped())
        .spawn()?;
    let res = child
        .stdin
        .take()
        .ok_or_else(|| err("Pipe"))?
        .write_all(&bytes);
    let ok = child.wait()?.success();
    require(ok, "Version non approuvée")?;
    res?;
    Ok(bytes)
}
fn version_core(s: &str) -> R<[u32; 3]> {
    let mut parts = s.split('.');
    let mut result = [0; 3];
    for n in &mut result {
        let part = parts.next().ok_or_else(|| err("Version"))?;
        require(
            part.bytes().all(|b| b.is_ascii_digit()) && (!part.starts_with('0') || part == "0"),
            "Version",
        )?;
        *n = part.parse().map_err(|_| err("Version"))?;
    }
    require(parts.next().is_none(), "Version")?;
    Ok(result)
}
fn newer(candidate: &str, current: &str) -> R<bool> {
    let (core, rc) = current
        .split_once("-rc.")
        .map_or((current, false), |(s, n)| (s, n.parse::<u32>().is_ok()));
    let proposed = version_core(candidate)?;
    let installed = version_core(core)?;
    Ok(proposed > installed || (rc && proposed == installed))
}
fn standalone(root: &Path) -> R {
    let base = root.join(".local/share/eclipse-native");
    crate::scheduler::deployment_ready(&base)?;
    for path in [
        root.join("Applications/Eclipse.app"),
        root.join("Applications/Eclipse Signature.app"),
        base.join("paired-v1"),
    ] {
        require(
            matches!(path.symlink_metadata(), Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "Installation associée. Mettre à jour ensemble l’application et le moteur.",
        )?;
    }
    Ok(())
}
#[cfg(target_os = "macos")]
fn signature(p: &Path) -> R {
    let mut c = Command::new("/usr/bin/codesign");
    c.env_clear().args(["--verify", "--strict"]).arg(p);
    capture(c, &[], 15).map(drop)
}
#[test]
fn candidate_versions_and_pair() -> R {
    assert!(newer("2.1.0", "2.1.0-rc.3")?);
    assert!(!newer("2.1.0", "2.1.0")?);
    assert!(!newer("2.0.9", "2.1.0-rc.3")?);
    for v in ["2.1.1-rc.1", "3.1", "02.1.1", "2.2.0.1", "+3.0.1"] {
        assert!(newer(v, "2.1.0").is_err());
    }
    let t = tempfile::tempdir()?;
    standalone(t.path())?;
    fs::create_dir_all(t.path().join("Applications/Eclipse.app"))?;
    assert!(standalone(t.path()).is_err());
    Ok(())
}
pub fn apply(file: &Path, sig: &Path) -> R {
    let base = home().join(".local/share/eclipse-native");
    let dest = base.join("bin/eclipse");
    private(&base)?;
    private(&base.join("bin"))?;
    require(
        std::env::current_exe()?.canonicalize()? == dest && !dest.is_symlink(),
        "Seule la commande installée peut être mise à jour",
    )?;
    let _l = lock(&dest)?;
    standalone(&home())?;
    let installed = regular_input(&dest)?.metadata()?;
    require(
        installed.uid() == unsafe { libc::geteuid() }
            && installed.mode() & 0o022 == 0
            && installed.nlink() == 1,
        "Commande non conforme",
    )?;
    #[cfg(target_os = "macos")]
    signature(&dest)?;
    let bytes = verify(file, sig, &base.join("allowed_signers"))?;
    let digest = state::digest(&bytes);
    let mut tmp = tempfile::NamedTempFile::new_in(base.join("bin"))?;
    tmp.write_all(&bytes)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o700))?;
    tmp.as_file().sync_all()?;
    let candidate = tmp.into_temp_path();
    #[cfg(target_os = "macos")]
    signature(&candidate)?;
    guard::unlock(
        crate::authorization::Operation::Update,
        "Exécuter le contrôle de version de la mise à jour signée",
    )?;
    let v = capture(
        {
            let mut c = Command::new(&candidate);
            c.env_clear().env("HOME", home()).arg("--version");
            c
        },
        &[],
        10,
    )?;
    let version = v
        .trim()
        .strip_prefix("Eclipse ")
        .ok_or_else(|| err("Binaire inconnu"))?;
    require(
        newer(version, env!("CARGO_PKG_VERSION"))?,
        "Version identique ou antérieure refusée",
    )?;
    confirm(&format!("UPDATE {version}"))?;

    audit::logged(
        "update",
        serde_json::json!({"version":version,"sha256":digest}),
        || {
            require(
                state::digest(&fs::read(&candidate)?) == digest,
                "Le binaire préparé a changé",
            )?;
            standalone(&home())?;
            crate::files::verify_source(&installed, &dest.symlink_metadata()?)?;
            require(
                verify(&candidate, sig, &base.join("allowed_signers"))? == bytes,
                "Validation de publication refusée",
            )?;
            #[cfg(target_os = "macos")]
            signature(&candidate)?;
            let backup = base.join(format!(
                "eclipse-before-{}",
                jiff::Timestamp::now().as_second()
            ));
            let mut copy = tempfile::NamedTempFile::new_in(&base)?;
            std::io::copy(&mut regular_input(&dest)?, copy.as_file_mut())?;
            copy.as_file()
                .set_permissions(fs::Permissions::from_mode(0o700))?;
            copy.as_file().sync_all()?;
            crate::scheduler::same_engine(&dest, copy.path())?;
            copy.persist_noclobber(&backup).map_err(|e| e.error)?;
            crate::files::verify_source(&installed, &dest.symlink_metadata()?)?;
            candidate.persist(dest).map_err(|e| e.error)?;
            fs::File::open(base.join("bin"))?.sync_all()?;
            Ok(())
        },
    )
}
