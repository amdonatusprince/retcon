//! What the guard and the last rotation found, for Prometheus.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::Value;

/// What the guard counts.
#[derive(Clone, Debug, Default)]
pub struct Watched {
    pub keys: usize,
    /// Points it flagged since it started.
    pub flagged: u64,
    pub failed: u64,
    /// When it last looked, in seconds since 1970.
    pub looked: u64,
}

pub type Shared = Arc<Mutex<Watched>>;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Answers every request on `at` with the metrics.
pub fn serve(at: SocketAddr, watched: Shared, report: PathBuf) -> Result<()> {
    let listener = TcpListener::bind(at).with_context(|| format!("listening on {at}"))?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let watched = watched
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Err(error) = answer(stream, &text(&watched, last(&report).as_ref())) {
                eprintln!("the metrics were not sent: {error}");
            }
        }
    });
    Ok(())
}

fn answer(mut stream: TcpStream, body: &str) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    for line in BufReader::new((&stream).take(16 << 10)).lines() {
        if line?.is_empty() {
            break;
        }
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn last(report: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(report).ok()?).ok()
}

fn text(watched: &Watched, report: Option<&Value>) -> String {
    let mut text = String::new();
    let mut put = |name: &str, kind: &str, help: &str, values: &[(String, f64)]| {
        let _ = writeln!(text, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, value) in values {
            let _ = writeln!(text, "{name}{labels} {value}");
        }
    };
    let one = |value: f64| vec![(String::new(), value)];
    put(
        "retcon_revoked_keys",
        "gauge",
        "Keys the guard watches for.",
        &one(watched.keys as f64),
    );
    put(
        "retcon_flagged_points_total",
        "counter",
        "Points found with a revoked key.",
        &one(watched.flagged as f64),
    );
    put(
        "retcon_guard_failures_total",
        "counter",
        "Times the guard could not look.",
        &one(watched.failed as f64),
    );
    put(
        "retcon_guard_last_look_seconds",
        "gauge",
        "When the guard last looked.",
        &one(watched.looked as f64),
    );
    let Some(report) = report else {
        return text;
    };
    let number = |value: &Value| value.as_f64().unwrap_or(0.0);
    let count = |value: &Value| value.as_object().map_or(0.0, |all| all.len() as f64);
    let steps: Vec<(String, f64)> = report["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|step| {
            (
                format!("{{step={}}}", step["name"]),
                number(&step["seconds"]),
            )
        })
        .collect();
    let copies = |segments: &Value| -> f64 {
        let each = segments.as_array().into_iter().flatten();
        each.flat_map(|segment| segment["copies"].as_object().into_iter().flatten())
            .map(|(_, copies)| number(copies))
            .fold(0.0, |all, each| all + each)
    };
    let problems = report["problems"].as_array().map_or(0, Vec::len);
    let drive = [
        (
            "{when=\"before\"}".to_owned(),
            number(&report["on_the_drive"]),
        ),
        (
            "{when=\"after\"}".to_owned(),
            copies(&report["after"]["pool"]["segments"]),
        ),
    ];
    let gauge = "gauge";
    put(
        "retcon_rotation_began_seconds",
        gauge,
        "When the last rotation began.",
        &one(number(&report["began"])),
    );
    put(
        "retcon_rotation_duration_seconds",
        gauge,
        "How long the last rotation took.",
        &one(number(&report["seconds"])),
    );
    put(
        "retcon_rotation_step_seconds",
        gauge,
        "How long each of its steps took.",
        &steps,
    );
    put(
        "retcon_rotation_machines",
        gauge,
        "Machines it repaired.",
        &one(count(&report["machines"])),
    );
    put(
        "retcon_rotation_points",
        gauge,
        "Points it replaced.",
        &one(count(&report["points"])),
    );
    put(
        "retcon_rotation_problems",
        gauge,
        "What it left to the operator.",
        &one(problems as f64),
    );
    put(
        "retcon_drive_copies",
        gauge,
        "Copies of the old key on the drive.",
        &drive,
    );
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"{"began":1766000000,"seconds":91.5,"on_the_drive":14,"problems":["x"],
        "steps":[{"name":"the drive","seconds":40.5}],"machines":{"mch_1":{},"mch_2":{}},"points":{"pnt_1":"pnt_2"},
        "after":{"pool":{"segments":[{"copies":{"plain":2,"hex":1}}]}}}"#;

    #[test]
    fn a_report_is_told_in_numbers() {
        let watched = Watched {
            keys: 1,
            flagged: 2,
            failed: 0,
            looked: 5,
        };
        let text = text(&watched, Some(&serde_json::from_str(REPORT).unwrap()));
        for line in [
            "retcon_revoked_keys 1",
            "retcon_flagged_points_total 2",
            "retcon_rotation_duration_seconds 91.5",
            "retcon_rotation_step_seconds{step=\"the drive\"} 40.5",
            "retcon_rotation_machines 2",
            "retcon_drive_copies{when=\"before\"} 14",
            "retcon_drive_copies{when=\"after\"} 3",
        ] {
            assert!(
                text.lines().any(|each| each == line),
                "{line} is not in\n{text}"
            );
        }
    }

    #[test]
    fn the_dashboard_asks_for_metrics_there_are() {
        let dashboard: Value =
            serde_json::from_str(include_str!("../../../deploy/grafana.json")).unwrap();
        let told = text(
            &Watched::default(),
            Some(&serde_json::from_str(REPORT).unwrap()),
        );
        let mut asked = 0;
        for panel in dashboard["panels"].as_array().unwrap() {
            for target in panel["targets"].as_array().into_iter().flatten() {
                let query = target["expr"].as_str().unwrap();
                let name = query.find("retcon_").map(|at| &query[at..]).unwrap();
                let name = &name[..name
                    .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
                    .unwrap_or(name.len())];
                // The witness tells of its own.
                assert!(
                    name == "retcon_witness_calls_total"
                        || told.contains(&format!("# TYPE {name} ")),
                    "{name}"
                );
                asked += 1;
            }
        }
        assert!(asked >= 8);
    }
}
