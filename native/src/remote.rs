//! Native Docker and SFTP menus.
use crate::{ask, show_pages, state::Profile, term::*};
use std::io;

fn error(s: &str) -> io::Error {
    io::Error::other(s.to_owned())
}
pub(crate) fn id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

use crate::network::request;
fn display(output: String) -> io::Result<()> {
    let lines = output.lines().map(safe).collect::<Vec<_>>().join("\n");
    show_pages(if lines.is_empty() {
        "Terminé sans sortie"
    } else {
        &lines
    })
}

pub fn open(p: &Profile, key: &str) -> io::Result<()> {
    match key {
        "3" => {
            request(p, "ssh", &[])?;
            pause()
        }
        "4" => files(p),
        "5" => docker(p),
        _ => Err(error("Action inconnue")),
    }
}
fn files(p: &Profile) -> io::Result<()> {
    loop {
        header("FICHIERS // SFTP");
        ui_line!(
            "  {} · Transferts rapides vers de nouveaux dossiers uniquement",
            p.label
        );
        let mut menu = entries(&[
            ("p", "Double panneau Mac ⇄ serveur"),
            ("1", "Lister le dossier"),
            ("2", "Télécharger sur le Mac"),
            ("3", "Envoyer dans un nouveau dossier"),
            ("4", "SFTP interactif · bye pour revenir"),
            ("0", "Retour"),
        ]);
        if crate::desktop::active() {
            menu.retain(|(k, _)| k != "4");
        }
        match select(&menu)?.as_str() {
            "0" => return Ok(()),
            "p" => crate::transfers::open(p)?,
            "1" => display(request(p, "ls", &[&ask("Dossier distant [/]")?])?)?,
            "2" => {
                let file = ask("Fichier distant · chemin absolu")?;
                if !file.is_empty() {
                    display(request(
                        p,
                        "get",
                        &[&file, &ask("Dossier local [~/Downloads]")?],
                    )?)?;
                }
            }
            "3" => {
                let file = ask("Fichier local · chemin absolu ou ~/")?;
                if file.is_empty() {
                    continue;
                }
                let folder = ask("Nouveau dossier distant · chemin absolu")?;
                display(request(p, "put", &[&file, &folder])?)?;
            }
            "4" => {
                request(p, "sftp", &[])?;
            }
            _ => {}
        }
    }
}
pub(crate) struct Container<'a> {
    pub(crate) id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) status: &'a str,
    pub(crate) image: &'a str,
}
impl<'a> TryFrom<&'a str> for Container<'a> {
    type Error = io::Error;
    fn try_from(line: &'a str) -> io::Result<Self> {
        let mut fields = line.splitn(4, '|');
        let mut field = || {
            fields
                .next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| error("Ligne Docker incomplète"))
        };
        let row = Self {
            id: field()?,
            name: field()?,
            status: field()?,
            image: field()?,
        };
        if !id(row.id) {
            return Err(error("Identifiant Docker incorrect"));
        }
        Ok(row)
    }
}
fn docker(p: &Profile) -> io::Result<()> {
    loop {
        header("DOCKER // CONTENEURS");
        ui_line!("  {} · rootless", p.label);
        let raw = request(p, "list", &[])?;
        let mut items = Vec::new();
        let mut menu: Menu = Vec::new();
        for row in raw.lines() {
            if items.len() >= 1024 {
                return Err(error("Trop de conteneurs"));
            }
            let item = Container::try_from(row)?;
            menu.push((
                (items.len() + 1).to_string(),
                format!(
                    "{} · {} · {} · {}",
                    &item.id[..12],
                    safe(item.name),
                    safe(item.status),
                    safe(item.image)
                ),
            ));
            items.push(item.id);
        }
        menu.extend(entries(&[("r", "Actualiser"), ("0", "Retour")]));
        let choice = select(&menu)?;
        if choice == "0" {
            return Ok(());
        }
        let Some(&cid) = choice
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| items.get(n))
        else {
            continue;
        };
        header("DOCKER // ACTION");
        ui_line!("  {} · {}", p.name, cid);
        let op = match select(&entries(&[
            ("1", "Journaux"),
            ("2", "Démarrer"),
            ("3", "Arrêter"),
            ("4", "Redémarrer"),
            ("5", "Santé et consommation"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "1" => "logs",
            "2" => "start",
            "3" => "stop",
            "4" => "restart",
            "5" => "stats",
            _ => continue,
        };
        let mut token = String::new();
        if !matches!(op, "logs" | "stats") {
            let expected = format!("{op} {} {}", p.name, &cid[..12]);
            token = ask(&format!("Saisir {expected} pour confirmer"))?;
            if token != expected {
                continue;
            }
        }
        display(request(p, op, &[cid, &token])?)?;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_id() {
        assert!(super::id(&"a".repeat(64)));
        assert!(!super::id(&"a".repeat(12)));
        assert!(!super::id(&"A".repeat(64)));
    }
}
