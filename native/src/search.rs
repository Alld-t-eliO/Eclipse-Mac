//! Local search. No background index or remote queries.
use crate::{admin, ask, audit, state, support::*, tasks, term::*};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const LIMIT: usize = 40;
enum Hit {
    Command(&'static str),
    Script(String),
    Machine(String),
    File(PathBuf),
    Event(String),
}
struct Results {
    hits: Vec<(String, Hit)>,
    issues: Vec<String>,
}
impl Results {
    fn add(&mut self, kind: &str, label: &str, hit: Hit) {
        self.hits.push((format!("{kind} · {}", safe(label)), hit));
    }
    fn files(&mut self, root: &Path, q: &str) {
        let mut walk = WalkDir::new(root)
            .max_depth(6)
            .follow_root_links(false)
            .same_file_system(true)
            .into_iter();
        let mut count = 0;
        for _ in 0..10000 {
            let Some(entry) = walk.next() else { return };
            let Ok(e) = entry else { continue };
            if e.depth() == 0 {
                continue;
            }
            let name = e.file_name().to_string_lossy();
            if name.starts_with('.')
                || (e.depth() == 1 && name == "Library")
                || matches!(name.as_ref(), "node_modules" | "target")
            {
                if e.file_type().is_dir() {
                    walk.skip_current_dir();
                }
                continue;
            }
            if e.file_type().is_file() && name.to_lowercase().contains(q) {
                let label = e
                    .path()
                    .strip_prefix(root)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                self.add("Fichier", &label, Hit::File(e.path().to_owned()));
                count += 1;
                if count == LIMIT {
                    return;
                }
            }
        }
        self.issues.push("Parcours limité à 10 000 entrées".into());
    }
    fn find(q: &str) -> Self {
        let mut results = Self {
            hits: vec![],
            issues: vec![],
        };
        let has = |s: &str| s.to_lowercase().contains(q);
        for &(key, title) in admin::ACTIONS {
            if has(key) || has(title) {
                results.add("Commande", title, Hit::Command(key));
            }
        }
        match tasks::names() {
            Ok(names) => {
                for name in names.into_iter().filter(|n| has(n)).take(LIMIT) {
                    results.add("Script", &name, Hit::Script(name.clone()));
                }
            }
            Err(e) => results.issues.push(format!("Scripts · {e}")),
        }
        if q.is_empty() {
            return results;
        }
        match state::profiles() {
            Ok(profiles) => {
                for p in profiles
                    .into_iter()
                    .filter(|p| has(&p.name) || has(&p.label))
                    .take(LIMIT)
                {
                    results.add(
                        "Machine",
                        &p.name,
                        Hit::Machine(format!("{}\nDernier état local · {}", p.label, p.state)),
                    );
                }
            }
            Err(e) => results.issues.push(format!("Machines · {e}")),
        }
        match audit::matching(LIMIT, |e| has(&e.summary)) {
            Ok((_, events)) => {
                for row in events {
                    results.add("Journal", &row.summary, Hit::Event(row.summary.clone()));
                }
            }
            Err(e) => results.issues.push(format!("Journal · {e}")),
        }
        results.files(&state::home(), q);
        results
    }
}
pub fn open() -> R {
    let mut q = ask("Recherche locale · vide pour les commandes et scripts")?.to_lowercase();
    loop {
        let results = Results::find(&q);
        header("RECHERCHE GLOBALE");
        ui_line!(
            "« {} » · {} résultats · 40 maximum par catégorie",
            safe(&q),
            results.hits.len()
        );
        for issue in &results.issues {
            ui_line!("{}", safe(issue));
        }
        let mut menu: Menu = results
            .hits
            .iter()
            .enumerate()
            .map(|(i, (label, _))| ((i + 1).to_string(), label.clone()))
            .collect();
        menu.extend(entries(&[("/", "Nouvelle recherche"), ("0", "Retour")]));
        let k = select(&menu)?;
        if k == "/" {
            q = ask("Recherche")?.to_lowercase();
            continue;
        }
        let Some((_, hit)) = k
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| results.hits.get(i))
        else {
            return Ok(());
        };
        return match hit {
            Hit::Command(key) => admin::action(key),
            Hit::Script(name) => page(&tasks::script(name, &[], false)?),
            Hit::Machine(line) | Hit::Event(line) => page(line),
            Hit::File(p) => page(&format!("{}\n{}", p.display(), crate::batch::excerpt(p)?)),
        };
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_search() {
        let root = tempfile::tempdir().unwrap();
        let p = root.path();
        for dir in [".ssh", "Library", "target"] {
            std::fs::create_dir(p.join(dir)).unwrap();
            std::fs::write(p.join(dir).join("private"), b"").unwrap();
        }
        std::os::unix::fs::symlink(p.join(".ssh/private"), p.join("private-link")).unwrap();
        let mut r = Results {
            hits: vec![],
            issues: vec![],
        };
        r.files(p, "private");
        assert!(r.hits.is_empty());
        for i in 0..100 {
            std::fs::write(p.join(format!("public{i}")), b"").unwrap();
        }
        r.files(p, "public");
        assert_eq!(r.hits.len(), LIMIT);
    }
}
