//! Routes are selected by the engine. Request fields never grant an identity.
use crate::support::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Confidential,
    Change,
    Owner,
}
use Access::*;

/// Stable, non-personal audit vocabulary. No resource name enters this enum.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Files,
    BackupRead,
    MigrateResults,
    Restore,
    Docker,
    Check,
    Remote,
    Profile,
    Process,
    Schedule,
    Baseline,
    PasswordState,
    Script,
    Registry,
    Extension,
    Update,
    StoragePolicy,
    BackupDelete,
    RecoveryKit,
    BackupExport,
    ResultRead,
    SecurityCenter,
}
impl Operation {
    pub fn access(self) -> Access {
        use Operation::*;
        match self {
            ResultRead | BackupRead => Confidential,
            Files | Restore | Docker | Process | PasswordState | BackupDelete => Change,
            SecurityCenter | MigrateResults | Check | Remote | Profile | Schedule | Baseline
            | Script | Registry | Extension | Update | StoragePolicy | RecoveryKit
            | BackupExport => Owner,
        }
    }
}
pub fn unattended() -> bool {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(|a| a.to_str()) {
        Some("--monitor-tick" | "--scheduled-tick" | "--run-due") => true,
        Some("automation") => args.next().is_some_and(|s| s == "run-due"),
        _ => false,
    }
}

pub fn adaptive(
    op: &str,
    local: bool,
    gui: bool,
    identity_supplied: bool,
) -> R<(Access, &'static str)> {
    require(gui && !identity_supplied, "Interface propriétaire requise")?;
    require(
        local
            || !matches!(
                op,
                "install" | "uninstall" | "scan-decision" | "recover-memory" | "authorize-memory"
            ),
        "Action locale uniquement",
    )?;
    let label = match op {
        "read" => return Ok((Read, "")),
        // Swift owns the enclave key and performs biometric authentication for transfers.
        "report-open" | "report-export" | "report-list" | "report-outcome" => {
            return Ok((Confidential, ""))
        }
        "authorize-memory" => "Lire la clé et vérifier l’ancre du Trousseau",
        "recover-memory" => "Réautoriser cette image de surveillance et suspendre les sondes",
        "audit" => "Consulter le rapport confidentiel",
        "approve" => "Valider les catégories de confiance",
        "restore" => "Restaurer la référence",
        "revoke" => "Révoquer la validation",
        "configure" => "Modifier la supervision et les autorisations",
        "reset" => "Effacer le profil appris",
        "recalibrate" => "Recalibrer une métrique sur trois mesures vérifiées",
        "undo" => "Restaurer le profil appris",
        "scan-decision" => "Qualifier un constat du dernier contrôle local",
        "decision" => "Enregistrer une décision de sécurité",
        "install" => "Installer la supervision au prochain démarrage",
        "uninstall" => "Retirer la supervision",
        _ => return Err(err("Opération interdite")),
    };
    Ok((Owner, label))
}

pub fn remote(role: &str, op: &str) -> Option<Access> {
    if !matches!(role, "monitor" | "backup" | "operator" | "admin") {
        return None;
    }
    match op {
        "probe" | "volumes" | "inventory" => Some(Read),
        "list" | "stats" | "top" if matches!(role, "operator" | "admin") => Some(Read),
        "browse" | "ls" if role == "admin" => Some(Read),
        "logs" if matches!(role, "operator" | "admin") => Some(Confidential),
        "start" | "stop" | "restart" if matches!(role, "operator" | "admin") => Some(Change),
        "ssh" | "sftp" | "get" | "put" if role == "admin" => Some(Owner),
        "backup" if matches!(role, "operator" | "admin" | "backup") => Some(Change),
        _ => None,
    }
}

// Dedicated backup profiles may run the pre-authorised backup without a prompt.
pub fn autonomous(role: &str, op: &str) -> bool {
    matches!((role, op), ("backup", "backup"))
        || (matches!(op, "probe" | "inventory" | "volumes" | "list")
            && remote(role, op) == Some(Read))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_delegated_authority() -> R {
        for op in [
            "read",
            "audit",
            "configure",
            "approve",
            "decision",
            "report-open",
            "report-export",
            "report-outcome",
            "recover-memory",
            "authorize-memory",
            "install",
        ] {
            assert!(adaptive(op, true, false, false).is_err());
            assert!(adaptive(op, true, true, true).is_err());
        }
        assert!(adaptive("recover-memory", false, true, false).is_err());
        assert!(adaptive("unrecognized", true, true, false).is_err());
        assert_eq!(adaptive("audit", true, true, false)?.0, Owner);
        assert_eq!(adaptive("read", false, true, false)?.0, Read);
        Ok::<(), std::io::Error>(())
    }
    #[test]
    fn scheduled_scope() {
        for role in ["monitor", "backup", "operator", "admin"] {
            assert!(autonomous(role, "probe"));
            for op in ["stop", "get", "logs", "ssh", "sftp", "put", "unknown"] {
                assert!(!autonomous(role, op))
            }
        }
        assert!(autonomous("backup", "backup"));
        assert!(!autonomous("admin", "backup"));
        assert!(!autonomous("monitor", "list"));
        assert!(remote("unknown", "probe").is_none());
    }
}
