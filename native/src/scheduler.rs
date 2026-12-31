//! Optional user LaunchAgent. Registration takes effect at the next login.
use crate::{
    audit, guard,
    state::{self, home},
    support::*,
    term::*,
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
const LABEL: &str = "local.eclipse.run-due";
pub(crate) fn installed() -> PathBuf {
    home().join(".local/share/eclipse-native/bin/eclipse")
}
fn file() -> PathBuf {
    home()
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"))
}
pub fn manifest() -> R<Vec<u8>> {
    agent_manifest(LABEL, "--scheduled-tick")
}
pub(crate) fn agent_manifest(label: &str, flag: &str) -> R<Vec<u8>> {
    let mut d = plist::Dictionary::new();
    let exe = installed();
    d.insert("Label".into(), label.into());
    d.insert(
        "ProgramArguments".into(),
        plist::Value::Array(vec![
            exe.to_str().ok_or_else(|| err("Chemin invalide"))?.into(),
            flag.into(),
        ]),
    );
    d.insert("StartInterval".into(), 300i64.into());
    d.insert("ProcessType".into(), "Background".into());
    let mut data = Vec::new();
    plist::to_writer_xml(&mut data, &d).map_err(|_| err("Écriture plist impossible"))?;
    Ok(data)
}
fn configured(p: &Path) -> R<bool> {
    match state::bytes(p) {
        Ok(bytes) => {
            require(
                bytes == manifest()?,
                "Fichier LaunchAgent différent. Modification refusée.",
            )?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
pub(crate) fn check_install() -> R {
    require(
        cfg!(target_os = "macos")
            && std::env::current_exe()?.canonicalize()? == installed()
            && !installed().is_symlink(),
        "Utiliser la commande Eclipse installée sur macOS",
    )?;
    require(
        !std::env::vars_os().any(|(k, _)| {
            k.to_string_lossy().starts_with("ECLIPSE_")
                && k != "ECLIPSE_NO_ANIMATION"
                && k != "ECLIPSE_LINE_INPUT"
        }),
        "Utiliser les emplacements par défaut pour la planification",
    )
}
pub fn tick() -> R {
    if !configured(&file())? {
        return Ok(());
    }
    check_install()?;
    crate::tasks::run_jobs(None).map(drop)
}
fn create(p: &Path) -> R {
    let mut tmp =
        tempfile::NamedTempFile::new_in(p.parent().ok_or_else(|| err("Dossier absent"))?)?;
    tmp.write_all(&manifest()?)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(p).map_err(|e| e.error)?;
    Ok(())
}
pub fn menu() -> R {
    let p = file();
    let active = configured(&p)?;
    header("PLANIFICATION // MACOS");
    ui_line!(
        "{} · contrôle toutes les 5 minutes en session utilisateur",
        if active {
            "Agent configuré"
        } else {
            "Désactivée"
        }
    );
    ui_line!("Toutes les tâches activées, y compris les opérations distantes, seront examinées.\nActivation à la prochaine ouverture de session. La désactivation bloque les prochains lancements.");
    let action = if active { "DÉSACTIVER" } else { "ACTIVER" };
    match select(&entries(&[
        ("1", action),
        ("2", "Aperçu du fichier plist"),
        ("3", "Tâches actuellement échues"),
        ("0", "Retour"),
    ]))?
    .as_str()
    {
        "2" => return page(&String::from_utf8_lossy(&manifest()?)),
        "3" => return page(&crate::tasks::preview_due()?),
        "1" => {}
        _ => return Ok(()),
    }
    check_install()?;
    confirm(action)?;
    guard::unlock(&format!("{action} la planification Eclipse"))?;
    let _lock = lock(&state::app().join("scheduler"))?;
    private(p.parent().unwrap())?;
    require(configured(&p)? == active, "Configuration modifiée")?;
    audit::logged(
        "launch-agent",
        serde_json::json!({"origin":"interactive","enabled":!active}),
        || {
            if active {
                fs::remove_file(&p)
            } else {
                create(&p)
            }
        },
    )?;
    page(if active {
        "Planification désactivée. Le service sera déchargé à la déconnexion."
    } else {
        "Planification configurée pour la prochaine ouverture de session."
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_is_exclusive() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("agent.plist");
        assert!(!configured(&p).unwrap());
        create(&p).unwrap();
        assert!(configured(&p).unwrap());
        let v = plist::Value::from_file(&p).unwrap();
        let dict = v.as_dictionary().unwrap();
        assert_eq!(dict["StartInterval"].as_unsigned_integer(), Some(300));
        assert_eq!(
            dict["ProgramArguments"].as_array().unwrap()[1].as_string(),
            Some("--scheduled-tick")
        );
        fs::write(&p, b"foreign").unwrap();
        assert!(configured(&p).is_err());
        assert!(create(&p).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"foreign");
    }
}
