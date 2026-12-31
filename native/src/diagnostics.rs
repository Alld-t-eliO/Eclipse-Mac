//! Public explanations only. Never copy raw evidence, identifiers or commands.
use crate::state::text;
use serde_json::{json, Value};

fn describe(rule: &str, source: &str, unknown: bool) -> Value {
    if unknown {
        return json!({"source":source,"explanation":"Preuves insuffisantes ou contrôle incomplet. Ce résultat ne permet pas de conclure à une vulnérabilité.","next":"Vérifier la disponibilité, les autorisations et la date du dernier contrôle complet."});
    }
    let (expected,explanation,risk,next)=match rule{
 "listener"|"network"=>("Écoutes prévues sur les seules interfaces nécessaires","Une écoute TCP indique un service en attente. Une adresse générique peut couvrir plusieurs interfaces.","Une exposition non prévue est possible selon le routage et le pare-feu.","Identifier le service, son propriétaire et les interfaces autorisées avant toute intervention."),
 "process"|"processes"|"services"|"service"=>("Exécutables, chemins et propriétaires reconnus","Un changement de processus ou un chemin inhabituel peut accompagner une installation.","Un programme non reconnu peut accéder aux ressources de son compte.","Comparer le chemin, la signature et l’origine avec les installations prévues."),
 "integrity"|"filesystem"|"persistence"|"applications"|"timer"=>("Empreintes et droits conformes à l’état approuvé","Les fichiers sensibles ou les mécanismes de démarrage ont fait l’objet d’un contrôle.","Une modification non autorisée peut affecter les démarrages suivants.","Comparer l’inventaire et les changements de configuration autorisés."),
 "firewall"|"stealth"|"ssh"|"sharing"=>("Accès limités aux services autorisés","Le pare-feu ou les accès distants déterminent quelles connexions sont acceptées.","Une règle trop large peut exposer des services.","Vérifier les règles et les sessions nécessaires avant toute restriction."),
 "sip"|"filevault"|"gatekeeper"|"updates"|"xprotect"|"available-updates"=>("Protection active et système entretenu","Le contrôle porte sur un mécanisme de protection macOS. La présence d’un composant ne garantit pas son efficacité.","Une protection désactivée peut réduire la résistance du Mac.","Comparer avec les réglages système et les changements planifiés."),
 "docker"=>("Service sans privilèges root","Le contrôle porte sur les privilèges du moteur ou sur son inventaire.","Des privilèges excessifs peuvent affecter l’hôte.","Vérifier le mode rootless et les conteneurs autorisés."),
 "disk"|"backup_failures"|"backup"=>("Espace disponible et sauvegardes vérifiables","Une variation de volume peut accompagner une copie, une rotation ou un nettoyage.","Une saturation peut empêcher les écritures. Une baisse seule ne prouve aucune suppression.","Comparer les volumes et contrôler la dernière sauvegarde vérifiée."),
 "cpu"|"ram"|"swap"|"pressure"|"disk_MB_KiBs"|"rx_KiBs"|"tx_KiBs"=>("Plage du profil et seuils de la machine","Une charge ponctuelle peut accompagner une compilation ou une sauvegarde.","Une variation durable peut dégrader la disponibilité.","Comparer plusieurs mesures et vérifier les tâches en cours."),
 _=>return json!({"source":source,"explanation":"Aucune interprétation spécifique à cette règle.","next":"Comparer le constat aux données de la source avant de décider."})
 };
    json!({"source":source,"expected":expected,"explanation":explanation,"risk":risk,"next":next})
}
pub fn incident(i: &Value, a: &str) -> Value {
    let mut d = describe(
        text(&i["rule"]),
        if a == "mac" {
            "Sonde locale · historique Adaptive"
        } else {
            "Sonde distante SSH · historique Adaptive"
        },
        i["consistent"] == false || i["level"] == "UNKNOWN" || i["evidence"] == "partial",
    );
    if i["consistent"] != false
        && i["evidence"] == "observed"
        && i["level"] != "UNKNOWN"
        && i["compared"] == true
    {
        d["expected"] = json!("Empreinte de la catégorie identique à la référence validée");
    }
    d
}
pub fn finding(f: &Value) -> Value {
    let key = match text(&f["id"]) {
        k @ ("filesystem" | "persistence" | "xprotect") => k,
        _ => text(&f["title"]),
    };
    describe(
        key,
        "Mac local · dernier contrôle enregistré",
        !matches!(
            text(&f["level"]),
            "REVIEW" | "WARNING" | "ERROR" | "CRITICAL" | "OK" | "INFO"
        ),
    )
}
pub fn activity(event: &str, success: Option<bool>) -> Value {
    let explanation=match event.strip_suffix("-begin").unwrap_or(event){
 "script"|"job"|"automation"=>"Exécution ou planification locale. Vérifier le mode simulation et le compte rendu avant de conclure à une modification.",
 "job-skipped"=>"La tâche a été écartée. Consulter la condition ou la dépendance indiquée.",
 "monitor-change"|"monitor-tick"|"monitor-recovery"=>"Opération du moteur de supervision. Sa réussite ne certifie pas la sécurité de la cible.",
 "snapshot"|"restore-test"|"archive"=>"Opération de sauvegarde. La création d’une copie ne prouve pas sa restaurabilité.",
 "scan"=>"Contrôle local du Mac. Le statut indique le déroulement de l’analyse.",
 k if k.starts_with("infra-")=>"Action d’infrastructure. Vérifier le profil consigné et le résultat de l’opération.",
 _=>"Le journal atteste l’enregistrement de cette étape. Les effets non consignés restent inconnus."
 };
    let next = if event.ends_with("-begin") {
        "Retrouver l’entrée de fin avant de conclure."
    } else if success == Some(false) {
        "Vérifier le résultat et les autorisations avant de réessayer."
    } else {
        "Comparer avec les opérations autorisées à cette heure."
    };
    json!({"source":"Journal local vérifié · historique","explanation":explanation,"next":next})
}
