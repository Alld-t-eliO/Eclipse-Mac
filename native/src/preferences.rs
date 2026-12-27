//! Versioned presentation preferences. No credentials or executable commands.
mod profiles;
use crate::{
    ask, cockpit, state,
    support::*,
    term::{self, *},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::PathBuf,
    sync::{OnceLock, RwLock},
};

pub type Bindings = BTreeMap<String, String>;
const FREE: &str = "aeghmosuwyz";
const TARGETS: &str = "2456it/dbpnlqjc";
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    version: u8,
    pub theme: String,
    pub panels: String,
    pub layout: String,
    pub shortcuts: Bindings,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            version: 1,
            theme: term::DEFAULT.into(),
            panels: cockpit::DEFAULT_ORDER.into(),
            layout: "1".into(),
            shortcuts: Bindings::new(),
        }
    }
}
fn file() -> PathBuf {
    state::app().join("preferences.json")
}
fn validate(s: &Settings) -> R {
    require(s.version == 1, "Version de préférences inconnue")?;
    require(
        s.theme.len() <= 64
            && s.theme
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b'#' || c == b' '),
        "Thème invalide",
    )?;
    term::palette(&s.theme)?;
    cockpit::order(&s.panels)?;
    require(
        matches!(s.layout.as_str(), "1" | "2" | "3"),
        "Disposition inconnue",
    )?;
    let mut used = std::collections::BTreeSet::new();
    for (alias, k) in &s.shortcuts {
        require(
            alias.len() == 1
                && FREE.contains(alias)
                && k.len() == 1
                && TARGETS.contains(k)
                && used.insert(k),
            "Raccourci réservé, inconnu ou en double",
        )?;
    }
    Ok(())
}
fn decode(bytes: &[u8]) -> R<Settings> {
    require(bytes.len() <= 8192, "Préférences trop volumineuses")?;
    let s = serde_json::from_slice(bytes).map_err(|_| err("Format de préférences invalide"))?;
    validate(&s)?;
    Ok(s)
}
fn read() -> R<Settings> {
    match state::bytes(&file()) {
        Ok(b) => decode(&b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut s = Settings::default();
            for (name, target) in [
                ("theme", &mut s.theme),
                ("panels", &mut s.panels),
                ("layout", &mut s.layout),
            ] {
                let p = state::app().join(format!("{name}.json"));
                *target = load(&p, serde_json::json!(target))?
                    .as_str()
                    .ok_or_else(|| err("Anciennes préférences invalides"))?
                    .into();
            }
            validate(&s)?;
            Ok(s)
        }
        Err(e) => Err(e),
    }
}
fn cache() -> &'static RwLock<Settings> {
    static CACHE: OnceLock<RwLock<Settings>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(read().unwrap_or_default()))
}
pub fn current() -> Settings {
    cache().read().unwrap().clone()
}
fn commit(s: Settings) -> R {
    validate(&s)?;
    let colors = term::palette(&s.theme)?;
    write(&file(), &serde_json::to_vec_pretty(&s)?)?;
    *cache().write().unwrap() = s;
    *term::colors().write().unwrap() = colors;
    Ok(())
}
pub fn change(f: impl FnOnce(&mut Settings)) -> R {
    let _guard = lock(&file())?;
    let mut s = read()?;
    f(&mut s);
    crate::audit::interactive("preferences-change", || commit(s))
}
fn export(s: &Settings) -> R<PathBuf> {
    backup(&serde_json::to_vec_pretty(s)?, "preferences-")
}
fn backup(bytes: &[u8], prefix: &str) -> R<PathBuf> {
    export_private(prefix, ".json", |out| out.write_all(bytes))
}
pub(crate) fn describe(s: &Settings) -> String {
    let shortcuts = s
        .shortcuts
        .iter()
        .map(|(a, k)| format!("{a} → {k}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Thème {} · panneaux {} · disposition {}\nRaccourcis supplémentaires · {}",
        s.theme,
        s.panels,
        s.layout,
        if shortcuts.is_empty() {
            "aucun"
        } else {
            &shortcuts
        }
    )
}
fn import() -> R {
    let source = path(&ask("Chemin du fichier JSON")?)?;
    let new = decode(&state::bytes(&source)?)?;
    ui_line!("{}", describe(&new));
    let before = state::bytes(&file()).or_else(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Ok(Vec::new())
        } else {
            Err(e)
        }
    })?;
    let previous = read().ok();
    confirm("IMPORT")?;
    let guard = lock(&file())?;
    let backup = if let Some(previous) = previous {
        require(
            read()? == previous,
            "Préférences modifiées pendant la confirmation",
        )?;
        Some(export(&previous)?)
    } else if file().try_exists()? {
        require(
            state::bytes(&file())? == before,
            "Préférences modifiées pendant la confirmation",
        )?;
        Some(backup(&before, "unreadable-")?)
    } else {
        require(
            before.is_empty(),
            "Préférences supprimées pendant la confirmation",
        )?;
        None
    };
    crate::audit::interactive("preferences-import", || commit(new))?;
    drop(guard);
    if let Some(p) = backup {
        page(&format!(
            "Anciennes préférences enregistrées dans {}",
            p.display()
        ))?;
    }
    Ok(())
}
fn shortcuts() -> R {
    ui_line!("Touches libres · {FREE}\n2 alertes · 4 tâches · 5 historique · 6 maintenance · i infrastructure · t outils\n/ recherche · d diagnostic · b sauvegardes · p performances · n notifications\nl direct · q file · j journal · c apparence");
    let a = ask("Touche supplémentaire · 0 retour")?.to_ascii_lowercase();
    if a == "0" {
        return Ok(());
    }
    require(
        a.len() == 1 && FREE.contains(&a),
        "Touche réservée ou invalide",
    )?;
    let k = ask("Touche d’origine · - pour retirer ce raccourci")?.to_ascii_lowercase();
    change(|s| {
        if k == "-" {
            s.shortcuts.remove(&a);
        } else {
            s.shortcuts.insert(a, k);
        }
    })
}
pub fn open() -> R {
    loop {
        header("CONFIGURATION");
        match read() {
            Ok(s) => ui_line!("{}", describe(&s)),
            Err(e) => ui_line!("Préférences illisibles · {}", safe(&e.to_string())),
        }
        let result = match select(&entries(&[
            ("1", "Apparence et panneaux"),
            ("2", "Raccourcis de l’accueil"),
            ("p", "Profils de configuration"),
            ("e", "Exporter les préférences"),
            ("i", "Importer un fichier JSON"),
            ("d", "Diagnostic des dépendances"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "1" => term::theme(),
            "2" => shortcuts(),
            "p" => profiles::open(),
            "e" => read()
                .and_then(|s| crate::audit::interactive("preferences-export", || export(&s)))
                .and_then(|p| page(&p.display().to_string())),
            "i" => import(),
            "d" => page(&crate::doctor::report()),
            "0" => return Ok(()),
            _ => continue,
        };
        if let Err(e) = result {
            page(&e.to_string())?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_settings() {
        let mut s = Settings::default();
        assert_eq!(decode(&serde_json::to_vec(&s).unwrap()).unwrap(), s);
        for (a, k) in [
            ("0", "i"),
            ("a", "3"),
            ("x", "j"),
            ("ab", "n"),
            ("a", "shell"),
        ] {
            s.shortcuts = Bindings::from([(a.into(), k.into())]);
            assert!(validate(&s).is_err());
        }
        assert!(decode(&[b' '; 8193]).is_err());
        assert!(decode(b"{").is_err());
        let mut v = serde_json::json!(Settings::default());
        v["command"] = serde_json::json!("foo");
        assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
}
