//! ACCUEIL and its menu stack belong to the native process.
use crate::{
    ask, fleet, local, show_pages,
    state::{self, Profile},
    term::*,
};
use crate::{audit, files, network, security, support::*, tasks, vault};
use serde_json::json;
use state::{app, location, text};
use std::io;

pub fn named(name: &str, op: &str) -> R {
    let p = state::profiles()?
        .into_iter()
        .find(|x| x.name == name)
        .ok_or_else(|| err("Profil inconnu"))?;
    match op {
        "status" => {
            ui_line!(
                "{}",
                fleet::render(&fleet::parse(&network::fleet(Some(&p))?)?, false)
            );
            Ok(())
        }
        "volumes" | "inventory" | "containers" | "ssh" | "sftp" => {
            let data = network::request(&p, if op == "containers" { "list" } else { op }, &[])?;
            for line in data.lines() {
                ui_line!("{}", safe(line));
            }
            Ok(())
        }
        _ => Err(err("Opération inconnue")),
    }
}
pub(crate) fn action(op: &str) -> R {
    match op {
        "mac" | "status" => page(&format!(
            "{}\n{}\n{}",
            local::system()?,
            run("/usr/sbin/system_profiler", &["SPHardwareDataType"]).unwrap_or_default(),
            run("/sbin/ifconfig", &[]).unwrap_or_default()
        )),
        "cache" => files::cache(),
        "security" => security::menu(),
        "scan" => security::show(false),
        "alerts" => security::alerts(),
        "snapshot" => page(&audit::interactive("snapshot", files::snapshot)?),
        "files" => files::manage(),
        "scripts" => tasks::scripts_menu(),
        "automations" => tasks::automations(None),
        "plugins" => tasks::plugins(),
        "recovery" => files::recover(),
        "logs" => page(&audit::report(true)?),
        "memory" | "notes" => files::notes(),
        "infra" | "vps" => infrastructure(),
        "metrics" => crate::dashboard::open(),
        "notifications" => crate::notices::open(),
        "doctor" => page(&crate::doctor::report()),
        "explorer" => crate::explorer::open(),
        "settings" => crate::preferences::open(),
        "maintenance" => maintenance(),
        "health" => crate::health::open(),
        "processes" => crate::processes::open(),
        "backups" => backup_center(),
        "journal" => crate::journal::open(),
        "diagnostics" => security::diagnostics(),
        "queue" => crate::queue::open(),
        "live" => crate::live::open(),
        _ => Err(err("Action inconnue")),
    }
}
pub(crate) const ACTIONS: &[(&str, &str)] = &[
    ("mac", "État du Mac"),
    ("cache", "Caches"),
    ("security", "Sécurité"),
    ("scan", "Analyse du Mac"),
    ("alerts", "Alertes"),
    ("snapshot", "Copie de récupération"),
    ("files", "Fichiers"),
    ("scripts", "Scripts"),
    ("automations", "Automatisations"),
    ("plugins", "Extensions"),
    ("recovery", "Récupération"),
    ("logs", "Journaux"),
    ("memory", "Bloc-notes privé · GUI"),
    ("infra", "Infrastructure"),
    ("doctor", "Diagnostic"),
    ("metrics", "Performances"),
    ("notifications", "Notifications"),
    ("explorer", "Explorateur de fichiers"),
    ("settings", "Configuration et raccourcis"),
    ("maintenance", "Maintenance"),
    ("health", "Santé générale"),
    ("processes", "Processus"),
    ("backups", "Sauvegardes"),
    ("journal", "Journal vérifié"),
    ("diagnostics", "Diagnostic et corrections"),
    ("queue", "File de tâches"),
    ("live", "Supervision en direct"),
];
fn caption(key: &str) -> &str {
    ACTIONS
        .iter()
        .find(|(k, _)| *k == key)
        .map_or(key, |(_, title)| *title)
}
fn favorites(selected: Option<&state::Favorite>) -> R {
    let file = location("ECLIPSE_FAVORIS_PATH", app().join("favorites.json"));
    if let Some(f) = selected {
        let b = state::bytes(&file)?;
        require(state::digest(&b) == f.token, "Favoris modifiés")?;
        let value: serde_json::Value = serde_json::from_slice(&b)?;
        let item = &value[&f.name];
        let t = text(&item["target"]);
        return match text(&item["kind"]) {
            "script" => page(&tasks::script(t, &[], true)?),
            "folder" => crate::explorer::explore(path(t)?.canonicalize()?),
            "action" => action(t),
            _ => Err(err("Valeur incorrecte · favori")),
        };
    }
    let name = ask("Nom du favori · Entrée pour annuler")?;
    if name.is_empty() {
        return Ok(());
    }
    let _l = lock(&file)?;
    let mut v = load(&file, json!({}))?;
    let map = v
        .as_object_mut()
        .ok_or_else(|| err("Valeur incorrecte · favoris"))?;
    if map.contains_key(&name) {
        confirm("REMOVE")?;
        map.remove(&name);
    } else {
        ui_line!(
            "{}",
            ACTIONS
                .iter()
                .map(|(key, _)| *key)
                .collect::<Vec<_>>()
                .join(" ")
        );
        let kind = ask("Type · action / folder (dossier) / script")?;
        let target = ask("Cible")?;
        require(
            match kind.as_str() {
                "action" => ACTIONS.iter().any(|(key, _)| *key == target),
                "folder" => path(&target)?.is_dir(),
                "script" => tasks::names()?.contains(&target),
                _ => false,
            },
            "Cible inconnue",
        )?;
        map.insert(
            name.clone(),
            json!({"label":name,"kind":kind,"target":target}),
        );
    }
    audit::interactive("favorites-change", || save(&file, &v))
}
pub(crate) fn handle(r: io::Result<()>) -> io::Result<()> {
    if let Err(e) = r {
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        ui_line!("  {}", red(&safe(&e.to_string())));
        pause()?;
    }
    Ok(())
}
fn resources() -> io::Result<()> {
    loop {
        header("MAC // ÉTAT LOCAL");
        match local::system() {
            Ok(s) => ui_line!("{s}"),
            Err(e) => ui_line!("{}", red(&safe(&e.to_string()))),
        }
        let options = entries(&[
            ("1", "Processus · CPU"),
            ("2", "Processus · mémoire résidente"),
            ("3", "Taille des caches"),
            ("4", "État de la sécurité"),
            ("5", "Réseau et matériel"),
            ("6", "Gestionnaire de processus"),
            ("0", "Retour"),
        ]);
        let key = select(&options)?;
        handle(match key.as_str() {
            "0" => return Ok(()),
            "1" | "2" => {
                let q = ask("Nom ou PID · Entrée pour les 20 premiers")?;
                local::top(key == "2", &q).and_then(|s| show_pages(&s))
            }
            "3" => local::caches().and_then(|s| show_pages(&s)),
            "4" => show_pages(&local::security()),
            "5" => action("mac"),
            "6" => crate::processes::open(),
            _ => continue,
        })?;
    }
}
fn machines(active: &mut Option<Profile>) -> io::Result<()> {
    loop {
        header("INFRASTRUCTURE // MACHINES");
        let list = state::profiles()?;
        let mut menu: Menu = list
            .iter()
            .enumerate()
            .map(|(i, p)| ((i + 1).to_string(), p.label.clone()))
            .collect();
        menu.push(("a".into(), "Ajouter une machine".into()));
        if active.is_some() {
            menu.extend(entries(&[
                ("e", "Modifier la sélection"),
                ("d", "Retirer la sélection"),
            ]));
        }
        menu.push(("0".into(), "Retour".into()));
        let k = select(&menu)?;
        if let Some(p) = k
            .parse::<usize>()
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| list.get(i))
        {
            *active = Some(p.clone());
            return Ok(());
        }
        match k.as_str() {
            "0" => return Ok(()),
            "a" => network::edit("add", None)?,
            "e" | "d" => {
                if let Some(p) = active.take() {
                    network::edit(if k == "e" { "edit" } else { "remove" }, Some(&p))?;
                }
            }
            _ => {}
        }
    }
}
fn infrastructure() -> io::Result<()> {
    let mut active: Option<Profile> = None;
    loop {
        let list = state::profiles()?;
        active = active.and_then(|selected| {
            list.iter()
                .find(|p| p.name == selected.name && p.tag == selected.tag)
                .cloned()
        });
        header("INFRASTRUCTURE // CENTRE DE CONTRÔLE");
        let panel = if let Some(p) = &active {
            ui_line!("  {} {}\n", pink("DISTANT"), p.label);
            vec!["DISTANT // DERNIER CONTRÔLE".into(), p.state.clone()]
        } else {
            vec![
                "INVENTAIRE".into(),
                format!("{} machine(s) enregistrée(s)", list.len()),
                "Choisir un profil avec [1].".into(),
                "Vérifier les clés des hôtes SSH.".into(),
            ]
        };
        let menu = entries(&[
            ("1", "Machines · sélectionner ou modifier"),
            ("2", "Surveillance"),
            ("3", "Terminal SSH"),
            ("4", "Gestion de fichiers · SFTP"),
            ("5", "Docker"),
            ("6", "NAS · volumes"),
            ("7", "Automatisations"),
            ("8", "Sauvegardes"),
            ("9", "Journaux"),
            ("o", "Tableau de bord hors ligne"),
            ("g", "Actualiser les machines et TLS"),
            ("v", "Services et paquets"),
            ("c", "Limites de stockage et alertes"),
            ("h", "Vérifier le journal"),
            ("e", "Exporter une copie chiffrée en tar"),
            ("0", "Retour au Mac"),
        ]);
        show(&menu, &panel);
        let k = choose(&menu)?;

        let result = match k.as_str() {
            "0" => return Ok(()),
            "1" => machines(&mut active),
            "3" | "4" | "5" => match active.as_ref() {
                Some(p) => crate::remote::open(p, &k),
                None => {
                    ui_line!("  Sélectionne une machine avec [1].");
                    pause()
                }
            },
            "9" => audit::report(true).and_then(|s| {
                let rows = s
                    .lines()
                    .skip(1)
                    .filter(|line| {
                        line.contains(" · infra-")
                            && active
                                .as_ref()
                                .is_none_or(|p| line.ends_with(&format!(" · {}", p.name)))
                    })
                    .collect::<Vec<_>>();
                page(&format!(
                    "Journal vérifié · {} résultats parmi les 200 derniers événements\n{}",
                    rows.len(),
                    rows.join("\n")
                ))
            }),
            "g" => network::fleet(None)
                .and_then(|s| fleet::parse(&s))
                .and_then(|rows| show_pages(&fleet::render(&rows, false))),
            "o" => state::offline(false).and_then(|s| show_pages(&s)),
            "h" => crate::audit::report(false).and_then(|s| show_pages(&s)),
            "c" => vault::config(),
            "e" => vault::export(),
            key => {
                if let Some(p) = active.as_ref() {
                    match key {
                        "2" => network::monitor(p),
                        "7" => tasks::automations(Some(p)),
                        "8" => backups(p),
                        "6" | "v" => network::request(
                            p,
                            if key == "6" { "volumes" } else { "inventory" },
                            &[],
                        )
                        .and_then(|s| page(&s)),
                        _ => continue,
                    }
                } else {
                    ui_line!("  Sélectionne une machine avec [1].");
                    pause()
                }
            }
        };
        handle(result)?;
    }
}
fn browse(kind: &str) -> io::Result<()> {
    let mut start = 0usize;
    let mut filter = String::new();
    loop {
        header(&format!("{} // LOCAL", caption(kind).to_uppercase()));
        if kind == "logs" {
            ui_line!("  Aperçu non vérifié · [h] vérifier tous les segments");
        }
        let mut lines =
            state::records(kind).unwrap_or_else(|_| vec!["Aperçu local indisponible".into()]);
        lines.retain(|line| line.to_lowercase().contains(&filter));
        if start >= lines.len() {
            start = 0;
        }
        if lines.is_empty() {
            ui_line!("  Aucun résultat local.");
        }
        for line in lines.iter().skip(start).take(10) {
            ui_line!("  {line}");
        }
        ui_line!(
            "\n  {} éléments affichables · page {}",
            lines.len(),
            start / 10 + 1
        );
        let mut menu = entries(&[
            ("/", "Filtrer"),
            ("n", "Suivant"),
            ("p", "Précédent"),
            ("m", "Gérer"),
            ("0", "Retour"),
        ]);
        if kind == "logs" {
            menu.insert(0, ("h".into(), "Historique vérifié".into()));
        }
        match select(&menu)?.as_str() {
            "0" => return Ok(()),
            "h" if kind == "logs" => {
                handle(crate::audit::report(true).and_then(|s| show_pages(&s)))?
            }
            "m" => action(kind)?,
            "n" if start + 10 < lines.len() => start += 10,
            "p" => start = start.saturating_sub(10),
            "/" => {
                filter = ask("Filtrer")?.to_lowercase();
                start = 0;
            }
            _ => {}
        }
    }
}
pub(crate) fn tool_actions() -> Menu {
    entries(&[
        ("1", "État du Mac"),
        ("2", "Fichiers locaux"),
        ("3", "Bloc-notes privé · GUI"),
        ("4", "Scripts locaux"),
        ("5", "Sécurité"),
        ("6", "Automatisations"),
        ("7", "Extensions"),
        ("8", "Récupération"),
        ("9", "Journaux"),
        ("10", "Infrastructure · VPS / NAS"),
        ("11", "Gestionnaire de processus"),
        ("12", "Planification macOS"),
        ("0", "Retour"),
    ])
}
fn tools() -> io::Result<()> {
    loop {
        header("TOUS LES OUTILS");
        let menu = tool_actions();
        let info = local::system().unwrap_or_else(|_| "Mesures locales indisponibles".into());
        let panel: Vec<String> = info.lines().map(String::from).collect();
        show(&menu, &panel);
        let k = choose(&menu)?;
        handle(match k.as_str() {
            "0" => return Ok(()),
            "1" => resources(),
            "10" => infrastructure(),
            "11" => crate::processes::open(),
            "12" => crate::scheduler::menu(),
            "2" => crate::explorer::open(),
            "3" => files::notes(),
            "4" => browse("scripts"),
            "5" => action("security"),
            "6" => browse("automations"),
            "7" => browse("plugins"),
            "8" => browse("recovery"),
            "9" => browse("logs"),
            _ => continue,
        })?;
    }
}
pub fn today() -> io::Result<()> {
    boot()?;
    let session = crate::cockpit::shell::enter()?;
    let mut position = crate::cockpit::Position::default();
    loop {
        let rich = crate::cockpit::supported();
        if !rich {
            header("ACCUEIL");
            match state::profiles() {
                Ok(rows) if !rows.is_empty() => {
                    ui_line!("  {}", cyan("INFRASTRUCTURE · DERNIER CONTRÔLE"));
                    for p in rows.iter().take(4) {
                        ui_line!("  {} · {}", p.name, p.state);
                    }
                    if rows.len() > 4 {
                        ui_line!("  +{} autres · [i]", rows.len() - 4);
                    }
                    println!();
                }
                Err(e) => ui_line!("  {}", red(&safe(&e.to_string()))),
                _ => {}
            }
            let (attention, changes) = state::overview();
            for (title, lines) in [
                ("À SURVEILLER", attention),
                ("CHANGEMENTS", changes),
                ("ACTIVITÉ RÉCENTE · NON VÉRIFIÉE", state::activity()),
            ] {
                ui_line!("  {}", cyan(title));
                for line in lines {
                    ui_line!("  {line}");
                }
                println!();
            }
        }
        let fav = state::favorites().unwrap_or_else(|_| {
            ui_line!("  Favoris indisponibles");
            vec![]
        });
        let mut menu: Menu = fav
            .iter()
            .enumerate()
            .map(|(i, f)| (format!("f{}", i + 1), f.label.to_string()))
            .collect();
        if !rich && !fav.is_empty() {
            ui_line!("  {}", cyan("FAVORIS"));
        }
        menu.extend(home_actions());
        let bindings = crate::preferences::current().shortcuts;
        for (alias, target) in &bindings {
            if let Some((_, label)) = menu.iter_mut().find(|(k, _)| k == target) {
                *label = format!("[{alias}] {label}");
            }
        }
        let k = if rich {
            sort_home(&mut menu);
            crate::cockpit::choose(&menu, &bindings, &mut position)?
        } else {
            let key = select(&menu)?;
            bindings.get(&key).cloned().unwrap_or(key)
        };
        let result = match k.as_str() {
            "0" => {
                drop(session);
                ui_line!(
                    "  {} {}",
                    cyan("ECLIPSE//ARRÊT"),
                    green("● FERMETURE RÉUSSIE")
                );
                return Ok(());
            }
            "p" => crate::dashboard::open(),
            "l" => crate::live::open(),
            "q" => crate::queue::open(),
            "j" => crate::journal::open(),
            "n" => crate::notices::open(),
            "b" => backup_center(),
            "v" => audit::interactive("restore-test", vault::restore_test).and_then(|s| page(&s)),
            "c" => crate::term::theme(),
            "r" => continue,
            "t" => tools(),
            "i" => infrastructure(),
            "6" => maintenance(),
            "7" => crate::health::open(),
            "1" => action("scan"),
            "2" => action("alerts"),
            "3" => action("snapshot"),
            "4" => browse("automations"),
            "5" => browse("logs"),
            "/" => crate::search::open(),
            "k" => crate::preferences::open(),
            "f" => favorites(None),
            "d" => action("doctor"),
            key => {
                if let Some(f) = key
                    .strip_prefix('f')
                    .and_then(|v| v.parse::<usize>().ok())
                    .and_then(|i| i.checked_sub(1))
                    .and_then(|i| fav.get(i))
                {
                    favorites(Some(f))
                } else {
                    continue;
                }
            }
        };
        handle(result)?;
    }
}

pub fn maintenance() -> R {
    loop {
        header("MAINTENANCE // STOCKAGE");
        match local::caches() {
            Ok(s) => ui_line!("{s}"),
            Err(e) => ui_line!("{}", red(&safe(&e.to_string()))),
        }
        match select(&entries(&[
            ("c", "Déplacer un cache vers la corbeille"),
            ("d", "Diagnostic et recommandations"),
            ("b", "Sauvegardes et calendrier"),
            ("r", "Recalculer"),
            ("0", "Retour"),
        ]))?
        .as_str()
        {
            "0" => return Ok(()),
            "c" => handle(action("cache"))?,
            "d" => handle(security::diagnostics())?,
            "b" => handle(backup_center())?,
            _ => {}
        }
    }
}
pub fn backup_center() -> R {
    loop {
        header("SAUVEGARDES // CALENDRIER");
        ui_line!("{}", vault::calendar()?);
        let mut menu = entries(&[
            ("l", "Récupération locale"),
            ("c", "Comparer deux copies locales"),
            ("h", "Historique des sauvegardes et restaurations"),
            ("a", "Planifier les essais locaux"),
            ("e", "Exporter ou gérer le kit de secours"),
        ]);
        let profiles = state::read_profiles(false)?;
        menu.extend(
            profiles
                .iter()
                .enumerate()
                .map(|(i, p)| ((i + 1).to_string(), p.label.clone())),
        );
        menu.push(("0".into(), "Retour".into()));
        let k = select(&menu)?;
        match k.as_str() {
            "0" => return Ok(()),
            "l" => handle(files::recover())?,
            "c" => handle(crate::comparison::open(&files::recovery()))?,
            "h" => handle(page(&crate::notices::lines("backup")?.join("\n")))?,
            "a" => handle(tasks::automations(None))?,
            "e" => handle(vault::export())?,
            _ => {
                if let Some(p) = k
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| i.checked_sub(1))
                    .and_then(|i| profiles.get(i))
                {
                    handle(backups(p))?
                }
            }
        }
    }
}
pub(crate) fn backups(p: &Profile) -> R {
    header("SAUVEGARDES // AES-256-GCM");
    ui_line!("{} · {}", p.label, safe(text(&p.raw["folder"])));
    ui_line!("{}", vault::status(p)?);
    match select(&entries(&[
        ("1", "Créer une sauvegarde chiffrée"),
        ("2", "Exporter ou gérer le kit de secours"),
        ("3", "Vérifier la dernière copie et gérer le quota"),
        ("4", "Planifier une copie ou une vérification"),
        ("0", "Retour"),
    ]))?
    .as_str()
    {
        "1" => {
            confirm(&p.name)?;
            page(&network::request(p, "backup", &[])?)
        }
        "2" => vault::export(),
        "3" => vault::review(p),
        "4" => tasks::automations(Some(p)),
        _ => Ok(()),
    }
}

pub(crate) fn home_actions() -> crate::term::Menu {
    entries(&[
        ("1", "Analyser mon Mac et enregistrer le rapport"),
        ("2", "Centre d’alertes et suivi des corrections"),
        ("3", "Créer une copie de récupération Eclipse"),
        ("4", "Consulter les automatisations"),
        ("5", "Consulter l’historique"),
        ("6", "Maintenance · caches et espace disponible"),
        ("7", "Santé générale et rapport"),
        ("i", "Infrastructure · VPS / NAS"),
        ("t", "Tous les outils"),
        ("/", "Recherche globale"),
        ("k", "Configuration et raccourcis"),
        ("f", "Gérer les favoris"),
        ("d", "Vérifier l’installation"),
        ("p", "Performances · graphiques Mac et serveurs"),
        ("l", "Supervision en direct"),
        ("q", "File de tâches locales"),
        ("j", "Journal et export"),
        ("n", "Centre de notifications"),
        ("b", "Sauvegardes et calendrier"),
        ("v", "Tester une restauration"),
        ("c", "Apparence · thèmes et couleurs"),
        ("r", "Actualiser"),
        ("0", "Quitter"),
    ])
}

pub(crate) fn sort_home(menu: &mut crate::term::Menu) {
    let order = "7lpi2njq4b136v5t/fdkcr0";
    menu.sort_by_key(|(k, _)| order.find(k.as_str()).map_or(0, |i| i + 1));
}
