//! ECLIPSE/1 and /2 rows contain raw metrics, never terminal presentation or credentials.
use std::fmt::Write;
use std::io::{self, ErrorKind};

#[derive(Debug)]
pub struct Row {
    name: String,
    role: String,
    state: &'static str,
    metrics: [Option<f64>; 3],
    tls: String,
    alerts: Vec<&'static str>,
}

fn invalid() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        "Valeur incorrecte · réponse de la flotte",
    )
}

fn percent(raw: &str) -> io::Result<Option<f64>> {
    if raw == "-" {
        return Ok(None);
    }
    let n: f64 = raw.parse().map_err(|_| invalid())?;
    if !(0.0..=100.0).contains(&n) {
        return Err(invalid());
    }
    Ok(Some(n))
}

pub fn parse(input: &str) -> io::Result<Vec<Row>> {
    let mut lines = input.lines();
    let mut header = lines.next().ok_or_else(invalid)?.split('\t');
    let columns = match header.next() {
        Some("ECLIPSE/1") => 7,
        Some("ECLIPSE/2") => 8,
        _ => return Err(invalid()),
    };
    let mut limits = [0i32; 4];
    for (i, n) in limits.iter_mut().enumerate() {
        *n = header
            .next()
            .ok_or_else(invalid)?
            .parse()
            .map_err(|_| invalid())?;
        let max = if i == 3 { 365 } else { 100 };
        if !(1..=max).contains(n) {
            return Err(invalid());
        }
    }
    if header.next().is_some() {
        return Err(invalid());
    }
    let mut result = Vec::new();
    for line in lines {
        let v: Vec<&str> = line.split('\t').collect();
        if result.len() >= 256
            || v.len() != columns
            || v[0].is_empty()
            || v[0].len() > 40
            || !v[0]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            || !matches!(v[1], "monitor" | "backup" | "operator" | "admin")
            || !matches!(v[2], "0" | "1")
        {
            return Err(invalid());
        }
        let metrics = [percent(v[3])?, percent(v[4])?, percent(v[5])?];
        let mut alerts = Vec::new();
        let state = if v[2] == "1" {
            alerts.push("SSH-ERROR");
            "ERROR"
        } else {
            for (i, key) in ["CPU", "RAM", "DISK"].into_iter().enumerate() {
                if let Some(value) = metrics[i] {
                    if value >= f64::from(limits[i]) {
                        alerts.push(key);
                    }
                }
            }
            if metrics.contains(&None) {
                "PARTIAL"
            } else {
                "OK"
            }
        };
        let tls = match v[6] {
            "-" => String::from("-"),
            code @ ("ERR" | "DNS" | "TCP" | "TLS" | "CERT") => {
                alerts.push("TLS");
                String::from(code)
            }
            s => {
                let days: i32 = s.parse().map_err(|_| invalid())?;
                if days <= limits[3] {
                    alerts.push("TLS");
                }
                format!("{days}d")
            }
        };
        if columns == 8 && v[7] != "-" && v[7].parse::<u64>().map_err(|_| invalid())? > 0 {
            alerts.push("SERVICES");
        }
        result.push(Row {
            name: v[0].into(),
            role: v[1].into(),
            state,
            metrics,
            tls,
            alerts,
        });
    }
    Ok(result)
}

impl Row {
    fn warning(&self) -> bool {
        self.state != "OK" || !self.alerts.is_empty()
    }
    fn flags(&self) -> String {
        if self.alerts.is_empty() {
            "-".to_owned()
        } else {
            self.alerts.join(",")
        }
    }
}

pub fn sort(rows: &mut [Row], key: &str) {
    match key {
        "c" | "m" | "d" => {
            let index = match key {
                "c" => 0,
                "m" => 1,
                _ => 2,
            };
            rows.sort_by(|a, b| {
                b.metrics[index]
                    .unwrap_or(-1.)
                    .total_cmp(&a.metrics[index].unwrap_or(-1.))
            });
        }
        _ => rows.sort_by(|a, b| a.name.cmp(&b.name)),
    }
}
pub fn render(rows: &[Row], only: bool) -> String {
    let count = rows.iter().filter(|row| row.warning()).count();
    let failed = rows.iter().filter(|row| row.state == "ERROR").count();
    let mut view = format!(
        " {} machines   ·   {} à surveiller   ·   {} erreurs SSH\n\n",
        rows.len(),
        count,
        failed
    );
    view.push_str(
        " MACHINE              RÔLE       ÉTAT     CPU     RAM     DISQUE  TLS     ALERTES\n",
    );
    for row in rows {
        if only && !row.warning() {
            continue;
        }
        let color = if row.state == "ERROR" {
            31
        } else if row.warning() {
            33
        } else {
            32
        };
        let [cpu, ram, disk] = row.metrics.map(|v| match v {
            Some(n) => format!("{n:.1}%"),
            None => String::from("-"),
        });
        writeln!(
            view,
            " {:20} {:10} \x1b[{}m{:8}\x1b[0m {:7} {:7} {:7} {:7} {}",
            row.name,
            row.role,
            color,
            row.state,
            cpu,
            ram,
            disk,
            row.tls,
            row.flags()
        )
        .unwrap();
    }
    view
}

pub fn check(input: &str) -> io::Result<()> {
    for row in parse(input)? {
        println!("{}\t{}\t{}", row.name, row.state, row.flags());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thresholds() {
        let data = "ECLIPSE/1\t90\t85\t85\t30\na\tmonitor\t0\t90\t-\t84.9\t30\n";
        let rows = parse(data).unwrap();
        assert_eq!(rows[0].flags(), "CPU,TLS");
        assert_eq!(rows[0].state, "PARTIAL");
        assert!(parse(&data.replace("84.9", "NaN")).is_err());
        assert!(parse(&data.replace("ECLIPSE/1", "ECLIPSE/9")).is_err());
    }
    #[test]
    fn services_and_sort() {
        let mut rows=parse("ECLIPSE/2\t90\t85\t85\t30\na\tmonitor\t0\t1\t0\t0\t-\t2\nb\tmonitor\t0\t7\t0\t0\t-\t-\n").unwrap();
        sort(&mut rows, "c");
        assert_eq!(rows[0].name, "b");
        assert!(!rows[0].warning());
        assert_eq!(rows[1].flags(), "SERVICES");
    }
    #[test]
    fn filter() {
        let data = "ECLIPSE/1\t90\t85\t85\t30\nalpha\tmonitor\t0\t0\t21\t50\t-\nbeta\tbackup\t1\t-\t-\t-\tERR\n";
        let rows = parse(data).unwrap();
        assert!(render(&rows, false).contains("alpha"));
        assert!(!render(&rows, true).contains("alpha"));
        assert!(render(&rows, true).contains("beta"));
        assert_eq!(rows[1].flags(), "SSH-ERROR,TLS");
    }
}
