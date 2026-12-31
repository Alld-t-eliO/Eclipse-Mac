//! Output contracts are selected by internal call sites, never by client JSON.
use super::*;
pub enum Audience {
    Console,
    Desktop,
    #[cfg_attr(not(test), allow(dead_code))]
    Integration,
}
pub fn posture(c: &Connection, a: &str, who: Audience) -> R<Value> {
    require(
        !matches!(who, Audience::Integration),
        "Identité non autorisée",
    )?;
    let v = last(c, "assets", a)?;
    let policy = Policy::load(c, a)?;
    let count = sql(c.query_row(
        "SELECT count(*) FROM active_rules WHERE asset=?1",
        [a],
        |r| r.get::<_, i64>(0),
    ))?;
    let last_at = num(&v, "last");
    Ok(
        json!({"schema":1,"last":last_at,"open":count,"enabled":policy.enabled,"stale":last_at==0||!(0..=policy.interval*120).contains(&(clock()-last_at)),"state":v["state"].as_str().unwrap_or("unverified")}),
    )
}
pub fn dashboard() -> R<Value> {
    if !store::present()? {
        return Ok(Value::Null);
    }
    let devices = assets()?;
    store::access(false, false, false, |c| {
        let mut result = json!({});
        for d in devices {
            result[text(&d["name"])] = posture(c, text(&d["id"]), Audience::Desktop)?;
        }
        Ok(result)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_implicit_integration() -> R {
        let c = store::connection(None)?;
        assert!(posture(&c, "mac", Audience::Integration).is_err());
        let p = posture(&c, "mac", Audience::Desktop)?;
        assert_eq!(p["stale"], true);
        assert_eq!(p["state"], "unverified");
        assert!(p.get("hashes").is_none());
        Ok(())
    }
}
