//! Only a user-pinned publisher key outside the incoming package is trusted.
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
    // Verify private snapshots, never reopen the caller's mutable paths in ssh-keygen.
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
    let bytes = verify(file, sig, &base.join("allowed_signers"))?;
    let digest = state::digest(&bytes);
    let mut tmp = tempfile::NamedTempFile::new_in(base.join("bin"))?;
    tmp.write_all(&bytes)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o700))?;
    tmp.as_file().sync_all()?;
    let candidate = tmp.into_temp_path();
    guard::unlock("Exécuter le contrôle de version de la mise à jour signée")?;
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
    let parse = |s: &str| -> R<Vec<u32>> {
        let parts = s
            .split('.')
            .map(|x| x.parse::<u32>().map_err(|_| err("Version")))
            .collect::<R<Vec<_>>>()?;
        require(parts.len() == 3, "Version")?;
        Ok(parts)
    };
    require(
        parse(version)? > parse(env!("CARGO_PKG_VERSION"))?,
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
            let backup = base.join(format!(
                "eclipse-before-{}",
                jiff::Timestamp::now().as_second()
            ));
            fs::hard_link(&dest, &backup)?;
            let prior = base.join(format!(".previous-{}", std::process::id()));
            fs::hard_link(&backup, &prior)?;
            fs::rename(prior, base.join("previous"))?;
            candidate.persist(dest).map_err(|e| e.error)?;
            Ok(())
        },
    )
}
