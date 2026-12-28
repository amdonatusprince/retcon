//! A key's other end, as a Virtax host service: every machine reaches it at one
//! address, those cut off from the internet too. It accepts only the keys the
//! agent names, so a machine whose call it accepts works with the new key.
//!
//! Virtax runs it as a user of its own, so it is given hashes and never keys.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use retcon_core::Secret;
use retcon_core::wire::ACCEPTED;

static ACCEPTS: AtomicU64 = AtomicU64::new(0);
static REFUSALS: AtomicU64 = AtomicU64::new(0);

const PORT: u16 = 80;
/// More than any request it answers needs.
const MOST: u64 = 16 << 10;

fn main() -> Result<()> {
    let listen = std::env::args()
        .find_map(|argument| argument.strip_prefix("--listen=").map(str::to_owned))
        .context("no --listen=, which Virtax gives a host service")?;
    let listener = TcpListener::bind((listen.parse::<IpAddr>()?, PORT))?;
    for stream in listener.incoming() {
        let stream = stream?;
        std::thread::spawn(move || {
            if let Err(error) = answer(stream) {
                eprintln!("a call was not answered: {error:#}");
            }
        });
    }
    Ok(())
}

fn answer(mut stream: TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let from = stream.peer_addr()?.ip();
    let mut request = BufReader::new(&stream).take(MOST);
    let mut first = String::new();
    request.read_line(&mut first)?;
    if first.starts_with("GET /metrics ") {
        return send(&mut stream, "200 OK", &metrics());
    }
    let key = bearer(request)?;
    // Read at each call: a rotation changes it.
    let accepted = std::fs::read_to_string(ACCEPTED).unwrap_or_default();
    let (status, body) = judge(key.as_ref(), &accepted);
    println!("{from} {body}");
    let calls = if status.starts_with("200") {
        &ACCEPTS
    } else {
        &REFUSALS
    };
    calls.fetch_add(1, Ordering::Relaxed);
    send(&mut stream, status, &format!("{body}\n"))
}

fn metrics() -> String {
    let (accepted, refused) = (
        ACCEPTS.load(Ordering::Relaxed),
        REFUSALS.load(Ordering::Relaxed),
    );
    format!(
        "# HELP retcon_witness_calls_total Calls, by whether their key was accepted.\n\
         # TYPE retcon_witness_calls_total counter\n\
         retcon_witness_calls_total{{result=\"accepted\"}} {accepted}\n\
         retcon_witness_calls_total{{result=\"refused\"}} {refused}\n"
    )
}

/// Prometheus takes no metrics from an answer that does not name its format.
fn send(stream: &mut TcpStream, status: &str, body: &str) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}

/// The key of `Authorization: Bearer KEY`, in the lines after the first.
fn bearer(request: impl BufRead) -> Result<Option<Secret>> {
    let mut key = None;
    for line in request.lines() {
        let line = retcon_core::Zeroizing::new(line?);
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("authorization") {
            key = value
                .trim()
                .strip_prefix("Bearer ")
                .and_then(|key| Secret::new(key).ok());
        }
    }
    Ok(key)
}

fn judge(key: Option<&Secret>, accepted: &str) -> (&'static str, String) {
    match key {
        None => ("401 Unauthorized", "no key".into()),
        Some(key) if accepted.lines().any(|line| line == key.sha256()) => {
            ("200 OK", format!("accepted {}", key.fingerprint()))
        }
        Some(key) => ("401 Unauthorized", format!("refused {}", key.fingerprint())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_key_that_is_named_is_accepted() {
        let request = "Host: w\r\nauthorization: Bearer sk_live_0123456789\r\n\r\n";
        let key = bearer(request.as_bytes()).unwrap().unwrap();
        let named = format!("{}\n{}\n", "0".repeat(64), key.sha256());
        assert_eq!(judge(Some(&key), &named).0, "200 OK");
        assert_eq!(judge(Some(&key), "").0, "401 Unauthorized");
        assert_eq!(judge(None, &named).0, "401 Unauthorized");
        assert!(!judge(Some(&key), "").1.contains("0123456789"));
    }

    #[test]
    fn a_request_without_a_key_has_none() {
        assert!(bearer("Host: w\r\n\r\n".as_bytes()).unwrap().is_none());
    }
}
