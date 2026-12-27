// Named snapshots of UI settings. Never include machine profiles or credentials.
use super::{commit, describe, export, file, read, validate, Settings};
use crate::{ask, audit, state, support::*, term::*};
use std::collections::BTreeMap;

type Profiles = BTreeMap<String, Settings>;
fn path() -> std::path::PathBuf {
    state::app().join("ui-profiles.json")
}
fn check_name(name: &str) -> R {
    require(
        (1..=40).contains(&name.chars().count())
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || " _-".contains(c)),
        "Nom invalide · 1 à 40 lettres, chiffres, espaces, tirets ou soulignés",
    )
}
fn load_all() -> R<Profiles> {
    let data: Profiles = serde_json::from_value(load(&path(), serde_json::json!({}))?)?;
    require(data.len() <= 32, "Trop de profils")?;
    for (name, s) in &data {
        check_name(name)?;
        validate(s)?;
    }
    Ok(data)
}
fn save_profile(profiles: &Profiles, name: &str, value: Option<Settings>) -> R {
    check_name(name)?;
    let _guard = lock(&path())?;
    let mut latest = load_all()?;
    require(&latest == profiles, "Liste modifiée, réessayer")?;
    let action = if let Some(s) = value {
        require(
            latest.len() < 32 && !latest.contains_key(name),
            "Nom déjà utilisé ou limite de 32 profils atteinte",
        )?;
        latest.insert(name.into(), s);
        "ui-profile-save"
    } else {
        require(latest.remove(name).is_some(), "Profil introuvable")?;
        "ui-profile-remove"
    };
    audit::interactive(action, || {
        write(&path(), &serde_json::to_vec_pretty(&latest)?)
    })
}
fn apply(profile: &Settings) -> R {
    ui_line!("{}", describe(profile));
    let before = read()?;
    confirm("APPLY")?;
    let guard = lock(&file())?;
    require(read()? == before, "Réglages modifiés, réessayer")?;
    let backup = audit::interactive("ui-profile-apply", || {
        let backup = export(&before)?;
        commit(profile.clone())?;
        Ok(backup)
    })?;
    drop(guard);
    page(&format!(
        "Profil appliqué · réglages précédents dans {}",
        backup.display()
    ))
}
pub fn open() -> R {
    loop {
        let profiles = load_all()?;
        header("PROFILS DE CONFIGURATION");
        let mut menu = entries(&[("s", "Enregistrer les réglages actuels")]);
        menu.extend(
            profiles
                .keys()
                .enumerate()
                .map(|(i, name)| ((i + 1).to_string(), name.clone())),
        );
        menu.push(("0".into(), "Retour".into()));
        let key = select(&menu)?;
        if key == "0" {
            return Ok(());
        }
        if key == "s" {
            let name = ask("Nom du nouveau profil")?;
            save_profile(&profiles, &name, Some(read()?))?;
            continue;
        }
        let Some((name, s)) = key
            .parse::<usize>()
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| profiles.iter().nth(i))
        else {
            continue;
        };
        ui_line!("{name} · {}", describe(s));
        match select(&entries(&[
            ("a", "Appliquer"),
            ("d", "Supprimer le profil"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "a" => apply(s)?,
            "d" => {
                confirm("REMOVE")?;
                save_profile(&profiles, name, None)?;
            }
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_names() {
        assert!(check_name("Développement 2").is_ok());
        for name in ["", "../a", "a\nb", "<name>"] {
            assert!(check_name(name).is_err());
        }
    }
}
