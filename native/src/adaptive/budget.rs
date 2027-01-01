//! Capacity is shared by the entire sealed image. Thin only raw history;
//! learning samples, events, decisions and baseline data are separate records.
use super::*;
use rusqlite::params;

const MIB: i64 = 1024 * 1024;
pub(super) const CAP: i64 = 32 * MIB;
const HISTORY: i64 = 20 * MIB;
const ROW_ESTIMATE: i64 = 1024;
const RECENT: i64 = 96;
const WATERMARK: i64 = CAP - 4 * MIB;

fn scalar(c: &Connection, q: &str) -> R<i64> {
    sql(c.query_row(q, [], |r| r.get(0)))
}
fn usage(c: &Connection) -> R<(i64, i64)> {
    let page = scalar(c, "PRAGMA page_size")?;
    let image = scalar(c, "PRAGMA page_count")? * page;
    Ok((image, image - scalar(c, "PRAGMA freelist_count")? * page))
}
fn machines(c: &Connection, a: &str) -> R<i64> {
    sql(c.query_row("SELECT count(*) FROM (SELECT asset FROM assets UNION SELECT asset FROM monitoring_settings UNION SELECT ?1)",[a],|r|r.get(0)))
}
fn quota(n: i64) -> i64 {
    (HISTORY / ROW_ESTIMATE / n.max(1)).clamp(RECENT, 4096)
}
pub fn status(c: &Connection, a: &str, p: &Policy) -> R<Value> {
    let (image, used) = usage(c)?;
    let n = machines(c, a)?;
    let share = quota(n);
    let effective = p.capacity.min(share);
    let (raw, span): (i64, i64) = sql(c.query_row(
        "SELECT count(*),coalesce(max(at)-min(at),0) FROM observations WHERE asset=?1",
        [a],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    let reduced: i64 = sql(c.query_row(
        "SELECT coalesce(max(json_extract(body,'$.thinned')),0) FROM assets WHERE asset=?1",
        [a],
        |r| r.get(0),
    ))?;
    let wanted = (p.retention * 1440 + p.interval - 1) / p.interval;

    Ok(
        json!({"used":used,"image":image,"limit":CAP,"machines":n,"share":share,"effective":effective,
 "estimate":wanted.min(effective)*ROW_ESTIMATE,
 "remaining":CAP-used,"raw":raw,"span_seconds":span,"thinned":reduced,"requested":wanted,"limited":wanted>effective,
 "window_limited":p.window*1440>effective*p.interval,
 "pressure":used>=WATERMARK || n*RECENT*ROW_ESTIMATE>HISTORY}),
    )
}
pub fn validate(c: &Connection, a: &str, p: &Policy) -> R {
    let n = machines(c, a)?;
    if p.enabled && (n * RECENT * ROW_ESTIMATE > HISTORY || usage(c)?.1 >= CAP - MIB) {
        return Err(store::Issue::Capacity.error());
    }
    Ok(())
}

fn count(c: &Connection, a: &str) -> R<i64> {
    sql(c.query_row(
        "SELECT count(*) FROM observations WHERE asset=?1",
        [a],
        |r| r.get(0),
    ))
}

// Select actual samples, never averaged or fabricated values. Keep both extremes
// of each metric in each older block when possible. The newest 96 are untouched.
fn thin(c: &Connection, a: &str, mut total: i64, target: i64) -> R {
    let original = total;
    while total > target {
        let take = ((total - target).max(12) * 2).min(total - RECENT).min(512);
        let mut q=sql(c.prepare_cached("SELECT rowid,json_extract(body,'$.raw.cpu'),json_extract(body,'$.raw.ram'),json_extract(body,'$.raw.disk') FROM observations WHERE asset=?1 ORDER BY at,rowid LIMIT ?2"))?;
        let data = sql(q.query_map(params![a, take], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                [r.get::<_, Option<f64>>(1)?, r.get(2)?, r.get(3)?],
            ))
        }))?;
        let block = sql(data.collect::<rusqlite::Result<Vec<_>>>())?;
        let mut remove = Vec::new();
        for group in block.chunks(12) {
            let mut keep = [false; 12];
            for k in 0..3 {
                let values = group
                    .iter()
                    .enumerate()
                    .filter_map(|(i, row)| row.1[k].map(|v| (i, v)));
                if let Some((i, _)) = values.clone().min_by(|x, y| x.1.total_cmp(&y.1)) {
                    keep[i] = true;
                }
                if let Some((i, _)) = values.max_by(|x, y| x.1.total_cmp(&y.1)) {
                    keep[i] = true;
                }
            }
            for (i, (id, _)) in group.iter().enumerate() {
                if !keep[i] {
                    remove.push(*id);
                }
            }
        }
        if remove.is_empty() {
            remove.push(
                block
                    .first()
                    .ok_or_else(|| store::Issue::Capacity.error())?
                    .0,
            );
        }
        let n = remove.len().min((total - target) as usize);
        let mut del =
            sql(c.prepare_cached("DELETE FROM observations WHERE asset=?1 AND rowid=?2"))?;
        for id in &remove[..n] {
            require(
                sql(del.execute(params![a, id]))? == 1,
                "Rotation interrompue",
            )?;
        }
        total -= n as i64;
    }
    // Diagnostic counter only. Never rewrite a profile or create an asset.
    if original > total {
        sql(c.execute("UPDATE assets SET body=json_set(body,'$.thinned',coalesce(json_extract(body,'$.thinned'),0)+?2) WHERE asset=?1 AND id='current'",params![a,original-total]))?;
    }
    Ok(())
}

pub fn rotate(c: &Connection, a: &str, p: &Policy, at: i64) -> R {
    let cutoff = at - p.retention * 86400;
    sql(c.execute(
        "DELETE FROM observations WHERE asset=?1 AND at<?2",
        params![a, cutoff],
    ))?;
    let ceiling = quota(machines(c, a)?).min(p.capacity);
    let mut n = count(c, a)?;
    if n > p.capacity {
        sql(c.execute("DELETE FROM observations WHERE rowid IN (SELECT rowid FROM observations WHERE asset=?1 ORDER BY at DESC,rowid DESC LIMIT -1 OFFSET ?2)",params![a,p.capacity]))?;
        n = p.capacity;
    }
    if n > ceiling {
        thin(c, a, n, (ceiling - ceiling / 16).max(RECENT))?;
    }
    Ok(())
}

// Invoked inside the same rollback boundary, before writes. Physical page usage
// (including pages belonging to other histories) wins over estimates.
pub fn headroom(c: &Connection, extra: i64, before_operation: bool) -> R {
    let mut used = usage(c)?.1;
    if used + extra < WATERMARK {
        return Ok(());
    }
    if c.is_autocommit() {
        return Err(store::Issue::Capacity.error());
    }
    let mut q=sql(c.prepare("SELECT asset,count(*) FROM observations GROUP BY asset HAVING count(*)>?1 ORDER BY count(*) DESC,asset"))?;
    let sizes = sql(q.query_map([RECENT], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    }))?;
    let mut sizes = sql(sizes.collect::<rusqlite::Result<Vec<_>>>())?;
    drop(q);
    while used + extra >= WATERMARK - MIB && sizes.iter().any(|(_, n)| *n > RECENT) {
        for (a, n) in &mut sizes {
            if *n <= RECENT {
                continue;
            }
            let next = (*n * 3 / 4).max(RECENT);
            thin(c, a, *n, next)?;
            *n = next;
        }
        used = usage(c)?.1;
    }
    if !before_operation && used + extra > CAP - MIB {
        return Err(store::Issue::Capacity.error());
    }
    Ok(())
}
