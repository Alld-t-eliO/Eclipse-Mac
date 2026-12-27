use crate::{
    ask,
    network::{folder, request},
    state::{home, Profile},
    support::*,
    term::*,
};
use std::path::{Path, PathBuf};
const SIZE: usize = 12;
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    directory: bool,
}
struct Panel {
    root: PathBuf,
    items: Vec<Entry>,
    offset: usize,
}
impl Panel {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            items: Vec::new(),
            offset: 0,
        }
    }
    fn update(&mut self, mut items: Vec<Entry>) {
        items.sort_unstable_by(|a, b| {
            b.directory
                .cmp(&a.directory)
                .then_with(|| a.name.cmp(&b.name))
        });
        self.items = items;
        if self.offset >= self.items.len() {
            self.offset = 0;
        }
    }
    fn select(&self, number: &str, directory: bool) -> R<PathBuf> {
        let i = number
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .filter(|n| *n >= self.offset && *n < self.offset + SIZE)
            .ok_or_else(|| err("Choisir un numéro affiché"))?;
        let item = self.items.get(i).ok_or_else(|| err("Sélection absente"))?;
        require(
            directory == item.directory,
            if directory {
                "Sélectionner un dossier"
            } else {
                "Sélectionner un fichier"
            },
        )?;
        Ok(self.root.join(&item.name))
    }
    fn line(&self, i: usize) -> String {
        let n = self.offset + i;
        self.items
            .get(n)
            .map(|item| {
                format!(
                    "{:4} {} {}",
                    n + 1,
                    if item.directory { "DIR" } else { "   " },
                    safe(&item.name)
                )
            })
            .unwrap_or_default()
    }
    fn step(&mut self, next: bool) {
        if next {
            if self.offset + SIZE < self.items.len() {
                self.offset += SIZE;
            }
        } else {
            self.offset = self.offset.saturating_sub(SIZE);
        }
    }
}
fn remote_names(list: &str) -> Vec<Entry> {
    list.lines()
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let kind = cols.next()?.as_bytes().first()?;
            if !matches!(kind, b'd' | b'-') {
                return None;
            }
            let name = cols.nth(7)?;
            if cols.next().is_some() || name.contains('/') || folder(&format!("/{name}")).is_err() {
                return None;
            }
            Some(Entry {
                name: name.to_string(),
                directory: *kind == b'd',
            })
        })
        .collect()
}
fn as_text(p: &Path) -> R<&str> {
    p.to_str().ok_or_else(|| err("Chemin non UTF-8"))
}
fn local_names(root: &Path) -> R<Vec<Entry>> {
    let mut names = Vec::new();
    for e in root.read_dir()?.take(10000) {
        let e = e?;
        let kind = e.file_type()?;
        if kind.is_file() || kind.is_dir() {
            if let Ok(name) = e.file_name().into_string() {
                if safe(&name) == name {
                    names.push(Entry {
                        name,
                        directory: kind.is_dir(),
                    });
                }
            }
        }
    }
    Ok(names)
}
fn render(left: &Panel, right: &Panel) {
    let size = width().saturating_sub(5) / 2;
    ui_line!(
        "Mac · {}\nSFTP · {}",
        safe(as_text(&left.root).unwrap_or("—")),
        safe(as_text(&right.root).unwrap_or("—"))
    );
    if size < 25 {
        for (title, p) in [("MAC", left), ("SFTP", right)] {
            ui_line!("{title}");
            for i in 0..SIZE {
                let line = p.line(i);
                if !line.is_empty() {
                    ui_line!("{line}");
                }
            }
        }
    } else {
        ui_line!("{:<size$} │ SFTP", "MAC");
        for i in 0..SIZE {
            ui_line!("{:<size$.size$} │ {:.size$}", left.line(i), right.line(i));
        }
    }
    ui_line!("m / s + numéro pour ouvrir · m.. / s.. pour remonter · m+ m- s+ s- pour les pages");
}
pub fn open(p: &Profile) -> R {
    let mut left = Panel::new(home().canonicalize()?);
    let mut right = Panel::new(PathBuf::from("/"));
    let mut refresh = true;
    loop {
        if refresh {
            left.update(local_names(&left.root)?);
            right.update(remote_names(&request(
                p,
                "browse",
                &[as_text(&right.root)?],
            )?));
            refresh = false;
        }
        header(&format!("MAC ⇄ SFTP // {}", p.name));
        render(&left, &right);
        let k = ask("g Télécharger · e Envoyer · r Actualiser · 0 Retour")?;
        match k.as_str() {
            "0" => return Ok(()),
            "r" => refresh = true,
            "m+" | "m-" => left.step(k.ends_with('+')),
            "s+" | "s-" => right.step(k.ends_with('+')),
            "g" => {
                let src = right.select(&ask("Numéro du fichier distant")?, false)?;
                ui_line!("{} → {}", safe(as_text(&src)?), safe(as_text(&left.root)?));
                confirm("RECEVOIR")?;
                page(&request(p, "get", &[as_text(&src)?, as_text(&left.root)?])?)?;
                left.update(local_names(&left.root)?);
            }
            "e" => {
                let src = left.select(&ask("Numéro du fichier local")?, false)?;
                let name = ask("Nouveau sous-dossier distant")?;
                require(!name.contains('/') && !name.is_empty(), "Nom simple requis")?;
                let dest = right.root.join(name);
                folder(as_text(&dest)?)?;
                page(&request(p, "put", &[as_text(&src)?, as_text(&dest)?])?)?;
                refresh = true;
            }
            _ if k.starts_with('m') || k.starts_with('s') => {
                let local = k.starts_with('m');
                let panel = if local { &mut left } else { &mut right };
                let dest = if &k[1..] == ".." {
                    panel.root.parent().unwrap_or(&panel.root).to_owned()
                } else {
                    panel.select(k[1..].trim(), true)?
                };
                let items = if local {
                    require(
                        dest.starts_with(home().canonicalize()?) && dest.canonicalize()? == dest,
                        "Dossier local hors du répertoire personnel",
                    )?;
                    local_names(&dest)
                } else {
                    request(p, "browse", &[as_text(&dest)?]).map(|s| remote_names(&s))
                };
                match items {
                    Ok(items) => {
                        panel.root = dest;
                        panel.offset = 0;
                        panel.update(items);
                    }
                    Err(_) => page("Dossier inaccessible ou fichier ordinaire")?,
                }
            }
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selection_is_confined() {
        let mut panel = Panel::new("/data".into());
        let data = [
            "d .",
            "d ..",
            "- a.txt",
            "- sub/child",
            "- /absolute",
            "- invalid name",
            "- *",
            "d b",
            "l link",
        ]
        .map(|s| {
            let (kind, name) = s.split_once(' ').unwrap();
            format!("{kind}rwx------ ? 501 20 100 Dec 24 04:41 {name}")
        })
        .join("\n");
        panel.update(remote_names(&data));
        assert_eq!(panel.items.len(), 2);
        assert_eq!(panel.select("2", false).unwrap(), Path::new("/data/a.txt"));
        assert!(panel.select("1", false).is_err());
        assert!(panel.select("0", false).is_err());
        panel.update(
            (0..20)
                .map(|i| Entry {
                    name: i.to_string(),
                    directory: false,
                })
                .collect(),
        );
        assert!(panel.select("13", false).is_err());
        panel.step(true);
        assert!(panel.select("1", false).is_err());
    }
}
