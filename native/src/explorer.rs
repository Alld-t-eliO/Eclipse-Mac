use crate::{ask, files, state, support::*, term::*};
pub fn open() -> R {
    explore(state::home().canonicalize()?)
}
pub fn explore(mut folder: std::path::PathBuf) -> R {
    use std::fs;
    let home = state::home().canonicalize()?;
    let root = if folder.starts_with(&home) {
        home
    } else {
        folder.clone()
    };
    let mut page = 0usize;
    let mut hidden = false;
    let mut filter = String::new();
    loop {
        require(
            folder.starts_with(&root) && folder.canonicalize()? == folder,
            "Dossier modifié ou hors périmètre",
        )?;
        header("FICHIERS // EXPLORATEUR");
        ui_line!("  {}\n", safe(&folder.to_string_lossy()));
        ui_line!(
            "Filtre « {} » · 5 001 premières entrées examinées au maximum",
            safe(&filter)
        );
        let mut rows = Vec::new();
        for entry in fs::read_dir(&folder)?.take(5001).flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if (!hidden && name.starts_with('.'))
                || (!filter.is_empty() && !name.to_lowercase().contains(&filter))
            {
                continue;
            }
            let Ok(t) = entry.file_type() else { continue };
            let kind = if t.is_dir() {
                "DIR"
            } else if t.is_symlink() {
                "LINK"
            } else {
                "FILE"
            };
            rows.push((!t.is_dir(), name, kind, entry.path()));
        }
        rows.sort();
        if page * 10 >= rows.len() {
            page = 0;
        }
        let mut menu: Menu = rows
            .iter()
            .skip(page * 10)
            .take(10)
            .enumerate()
            .map(|(i, (_, name, kind, _))| {
                ((i + 1).to_string(), format!("{kind:4} · {}", safe(name)))
            })
            .collect();
        if folder != root {
            menu.extend(entries(&[("..", "Parent")]));
        }
        menu.extend(entries(&[
            ("/", "Filtrer par nom dans le dossier"),
            ("s", "Sélection multiple · taille, aperçu et copie"),
            ("n", "Suivant"),
            ("p", "Précédent"),
            ("h", "Afficher ou masquer les fichiers cachés"),
            ("m", "Opérations sur les fichiers"),
            ("0", "Retour"),
        ]));
        let key = select(&menu)?;
        match key.as_str() {
            "0" => return Ok(()),
            "m" => files::manage()?,
            "/" => {
                filter = ask("Nom · vide pour réinitialiser")?.to_lowercase();
                page = 0;
            }
            "s" => {
                let visible: Vec<_> = rows
                    .iter()
                    .skip(page * 10)
                    .take(10)
                    .map(|r| r.3.as_path())
                    .collect();
                crate::admin::handle(crate::batch::multiple(&visible))?;
            }
            "n" if (page + 1) * 10 < rows.len() => page += 1,
            "p" => page = page.saturating_sub(1),
            "h" => {
                hidden = !hidden;
                page = 0;
            }
            ".." if folder != root => {
                folder.pop();
                filter.clear();
                page = 0;
            }
            _ => {
                let Ok(i) = key.parse::<usize>() else {
                    continue;
                };
                if !(1..=10).contains(&i) {
                    continue;
                }
                let Some((_, name, _, path)) = rows.get(page * 10 + i - 1) else {
                    continue;
                };
                let meta = path.symlink_metadata()?;
                if meta.is_dir() {
                    folder = path.clone();
                    filter.clear();
                    page = 0;
                } else {
                    ui_line!(
                        "  {} · {} octets · {}",
                        safe(name),
                        meta.len(),
                        if meta.file_type().is_symlink() {
                            "Lien non suivi"
                        } else {
                            "Lecture seule"
                        }
                    );
                    pause()?;
                }
            }
        }
    }
}
