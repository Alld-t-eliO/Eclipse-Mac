use super::*;
use serde_json::json;

pub(super) fn minimize(key: &[u8], event: &str, success: bool, d: &Value) -> io::Result<Value> {
    let state = if success {
        if event.ends_with("-begin") {
            "started"
        } else {
            "success"
        }
    } else {
        match d["outcome"].as_str() {
            Some("denied") => "denied",
            Some("cancelled") => "cancelled",
            _ => "error",
        }
    };
    let mut out = json!({"outcome":state});
    if let Some(value) = d.get("operation") {
        if let Ok(op) = serde_json::from_value::<crate::authorization::Operation>(value.clone()) {
            out["operation"] = json!(op);
        }
    }
    let mut refs = Vec::new();
    for field in ["profile", "name", "job", "container", "asset"] {
        if let Some(value) = d[field].as_str().filter(|v| !v.is_empty()) {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| invalid())?;
            mac.update(b"Eclipse.audit.scope.v1\0");
            mac.update(field.as_bytes());
            mac.update(&[0]);
            mac.update(value.as_bytes());
            let token = format!("{:x}", mac.finalize().into_bytes());
            refs.push(format!("{field}#{}", &token[..16]));
        }
    }
    if !refs.is_empty() {
        out["scope"] = json!(refs.join(" · "));
    }
    for k in [
        "pid",
        "count",
        "duration_ms",
        "exit",
        "reserve_mib",
        "quota_mib",
        "keep",
    ] {
        if d[k].is_i64() || d[k].is_u64() {
            out[k] = d[k].clone();
        }
    }
    for k in ["deep", "preview", "enabled"] {
        if d[k].is_boolean() {
            out[k] = d[k].clone();
        }
    }
    if let Some(tag) = d["revision"]
        .as_str()
        .filter(|s| s.len() == 20 && s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        out["revision"] = json!(tag);
    }
    for k in ["sha256", "output", "operation_id"] {
        if let Some(v) = d[k].as_str().filter(|s| crate::execution::valid_id(s)) {
            out[k] = json!(v);
        }
    }
    for k in ["started", "finished"] {
        if let Some(t) = d[k]
            .as_str()
            .and_then(|v| v.parse::<jiff::Timestamp>().ok())
        {
            out[k] = json!(t.to_string());
        }
    }
    if let Some(origin @ ("interactive" | "gui" | "owner" | "scheduler" | "launchd" | "monitor")) =
        d["origin"].as_str()
    {
        out["origin"] = json!(origin);
    }
    if let Some(mode @ ("Simulation" | "Exécution" | "Manuel" | "Planifié")) = d["mode"].as_str()
    {
        out["mode"] = json!(mode);
    }
    if let Some(
        action @ ("security-center"
        | "result"
        | "sensitive"
        | "report-export"
        | "report-open"
        | "report-list"
        | "audit"
        | "approve"
        | "restore"
        | "revoke"
        | "configure"
        | "reset"
        | "recalibrate"
        | "undo"
        | "scan-decision"
        | "decision"
        | "install"
        | "uninstall"
        | "Relevé distant"
        | "Volumes"
        | "Conteneurs"
        | "Sauvegarde distante"
        | "Vérification de sauvegarde"
        | "Essai de restauration"
        | "Relevé système du Mac"
        | "Analyse de sécurité"
        | "Aperçu sans exécution"
        | "Commande non reconnue"
        | "Opération non reconnue"
        | "w"
        | "d"
        | "c"
        | "m"
        | "t"
        | "e"),
    ) = d["action"].as_str()
    {
        out["action"] = json!(action);
    }
    if d["archive"].is_string() {
        out["archive"] = json!("Sortie non enregistrée · vérifier le Trousseau et le stockage");
    }
    if let Some(reason @ ("prérequis non satisfait" | "espace disponible insuffisant sur le Mac")) =
        d["reason"].as_str()
    {
        out["reason"] = json!(reason);
    }
    if event == "monitor-tick" && d["reason"].is_string() {
        out["reason"] = json!(d["reason"]
            .as_str()
            .filter(|v| matches!(
                *v,
                "busy"
                    | "stale"
                    | "permissions"
                    | "capacity"
                    | "disk"
                    | "corrupt"
                    | "interrupted"
                    | "keychain"
                    | "freshness"
                    | "authentication"
                    | "storage"
            ))
            .unwrap_or("Échec de supervision · consulter le diagnostic local"));
    }
    Ok(out)
}

#[test]
fn no_free_text_in_new_events() -> io::Result<()> {
    let raw = json!({"job":"TÉMOIN","profile":"TÉMOIN","token":"TÉMOIN","reason":"TÉMOIN","args":["TÉMOIN"],"action":"TÉMOIN","origin":"scheduler","mode":"Planifié","exit":7,"outcome":"denied"});
    let out = minimize(&[1; 32], "job", false, &raw)?;
    assert!(!out.to_string().contains("TÉMOIN"));
    assert_eq!(out["outcome"], "denied");
    assert_eq!(out["exit"], 7);
    assert_eq!(
        out["scope"],
        minimize(&[1; 32], "job", false, &raw)?["scope"]
    );
    assert_ne!(
        out["scope"],
        minimize(&[2; 32], "job", false, &raw)?["scope"]
    );
    assert_eq!(
        minimize(&[1; 32], "job-begin", true, &raw)?["outcome"],
        "started"
    );
    assert_eq!(
        outcome(&Err::<(), _>(io::ErrorKind::Interrupted.into())),
        "cancelled"
    );
    Ok(())
}
