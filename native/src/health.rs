//! Offline health view. Export only typed aggregates, never raw log or profile fields.
use crate::{audit, dashboard, doctor, files, state, support::*, tasks, term::*};
use serde::Serialize;
use serde_json::{json, Value};
use std::{fs, path::Path};

#[derive(Serialize, Default)]
struct Readings {
    cpu: Option<u8>,
    ram: Option<u8>,
    disk: Option<u8>,
    alert: Option<bool>,
    age_minutes: Option<u64>,
}
fn readings(v: &Value) -> Readings {
    let pct = |k: &str| {
        v[k].as_f64()
            .filter(|n| (0.0..=100.0).contains(n))
            .map(|n| n.round() as u8)
    };
    Readings {
        cpu: pct("cpu"),
        ram: pct("ram"),
        disk: pct("disk"),
        alert: v["alert"].as_bool(),
        age_minutes: state::age(&v["at"])
            .filter(|n| *n >= 0)
            .map(|n| n as u64 / 60),
    }
}
fn copies(root: &Path) -> R<usize> {
    if !root.try_exists()? {
        return Ok(0);
    }
    require(root.symlink_metadata()?.is_dir(), "Répertoire invalide")?;
    let mut count = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry.file_name().to_string_lossy().starts_with("snapshot-")
        {
            count += 1;
        }
    }
    Ok(count)
}
fn failed_jobs(v: &Value) -> Option<usize> {
    let rows = v.as_array()?;
    let mut failed = 0;
    for row in rows {
        row.as_object()?;
        if !row["last_returncode"].is_null() && row["last_returncode"].as_i64()? != 0 {
            failed += 1
        }
    }
    Some(failed)
}
struct Summary {
    mac: Readings,
    free: Option<u64>,
    copies: Option<usize>,
    jobs: Option<usize>,
    alerts: Option<usize>,
    missing: usize,
    audit: &'static str,
}
fn number<T: ToString>(n: Option<T>, unit: &str) -> String {
    n.map(|v| format!("{}{unit}", v.to_string()))
        .unwrap_or_else(|| "—".into())
}
impl Summary {
    fn collect() -> Self {
        let mac = state::json(&dashboard::history("mac"))
            .ok()
            .and_then(|v| v.as_array()?.last().map(readings))
            .unwrap_or_default();
        let alerts = crate::security::latest()
            .ok()
            .and_then(|v| v["findings"].as_array().map(|_| state::count(&v)));
        Self {
            mac,
            alerts,
            free: fs2::available_space(state::home())
                .ok()
                .map(|n| n / 1048576),
            copies: copies(&files::recovery()).ok(),
            jobs: load(&tasks::jobs(), json!([]))
                .ok()
                .and_then(|v| failed_jobs(&v)),
            missing: doctor::missing(),
            audit: match audit::entries(0) {
                Ok(_) => "vérifié",
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent ou incomplet",
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => "occupé",
                Err(_) => "vérification impossible",
            },
        }
    }
    fn display(&self) -> String {
        let m = &self.mac;
        format!("Mac · dernier relevé il y a {}\nCPU {} · RAM {} · disque {} · alerte {}\nEspace disponible {} · copies locales présentes {}\nAlertes du dernier rapport {} · tâches en échec {}\nOutils indisponibles {} · journal {}\n— donnée indisponible · intégrité des copies non testée",
            number(m.age_minutes," min"),number(m.cpu,"%"),number(m.ram,"%"),number(m.disk,"%"),
            match m.alert{Some(true)=>"oui",Some(false)=>"non",None=>"—"},
            number(self.free," Mio"),number(self.copies,""),number(self.alerts,""),number(self.jobs,""),self.missing,self.audit)
    }
    fn anonymous(&self) -> Value {
        // Use ranges for storage and sample age. No timestamps, names, paths or arbitrary strings.
        json!({"format":1,"version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,
            "free_space":self.free.map(|n|match n{0..=1023=>"<1 GiB",1024..=10239=>"1-10 GiB",_=>">=10 GiB"}),
            "cpu_percent":self.mac.cpu,"ram_percent":self.mac.ram,"disk_percent":self.mac.disk,"metric_alert":self.mac.alert,
            "sample_age":self.mac.age_minutes.map(|n|match n{0..=4=>"<5 min",5..=59=>"<1 h",_=>">=1 h"}),
            "local_snapshot_count":self.copies,"last_scan_alerts":self.alerts,"failed_jobs":self.jobs,
            "unavailable_tools":self.missing,"audit_status":self.audit})
    }
    fn export(&self) -> R<String> {
        let p = export_private("diagnostic-", ".json", |file| {
            serde_json::to_writer_pretty(file, &self.anonymous())?;
            Ok(())
        })?;
        // A broken journal must not prevent a diagnostic export.
        if audit::record("support-export", true, json!({"origin":"interactive"})).is_err() {
            eprintln!("Rapport créé · journalisation indisponible");
        }
        Ok(p.display().to_string())
    }
}
pub fn export_current() -> R {
    println!("{}", Summary::collect().export()?);
    Ok(())
}
pub(crate) fn overview() -> String {
    Summary::collect().display()
}
pub(crate) fn actions() -> Menu {
    entries(&[
        ("p", "Performances"),
        ("a", "Alertes"),
        ("b", "Sauvegardes"),
        ("d", "Dépendances"),
        ("e", "Aperçu et export anonymisé"),
        ("r", "Actualiser"),
        ("0", "Retour"),
    ])
}
pub fn open() -> R {
    loop {
        let s = Summary::collect();
        header("SANTÉ GÉNÉRALE");
        ui_line!("{}", s.display());
        match select(&actions())?.as_str() {
            "0" => return Ok(()),
            "p" => dashboard::open()?,
            "a" => crate::security::alerts()?,
            "b" => crate::admin::backup_center()?,
            "d" => page(&doctor::report())?,
            "e" => {
                ui_line!("{}", serde_json::to_string_pretty(&s.anonymous())?);
                if crate::ask("Saisir EXPORT pour créer le fichier local")? == "EXPORT" {
                    page(&s.export()?)?;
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
    fn reject_invalid_metrics() {
        let m = readings(&json!({"cpu":-1,"ram":"secret","disk":101,"at":"unknown"}));
        assert!(m.cpu.is_none() && m.ram.is_none() && m.disk.is_none() && m.age_minutes.is_none());
        assert_eq!(failed_jobs(&json!([{"last_returncode":1},{}])), Some(1));
        assert_eq!(failed_jobs(&json!([false])), None);
    }
}
