//! What the controller and an agent say to each other: one line of JSON each
//! way over a Unix socket that only root can open.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "/run/retcon/agent.sock";
/// More than any question or answer: a peer that sends more is refused.
pub const MOST: u64 = 16 << 20;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum Ask {
    /// Which agent this is, and what it can reach.
    Hello,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: String,
    pub host: String,
    /// What is missing for this agent to do its work, if anything.
    pub lacks: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Done(serde_json::Value),
    Refused(String),
}

/// Things by a name: machines, layers, files.
pub type ByName<T> = BTreeMap<String, T>;

/// Reads one line, and refuses one that is too long.
pub fn read_line(from: impl Read) -> std::io::Result<String> {
    let mut line = String::new();
    BufReader::new(from.take(MOST)).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(std::io::Error::other(
            "the message was cut short, or is too long",
        ));
    }
    Ok(line)
}

/// Asks the agent at `socket`.
pub fn ask<T: DeserializeOwned>(socket: &Path, what: &Ask) -> Result<T, String> {
    let cannot = |error: std::io::Error| {
        format!("the agent at {} cannot be asked: {error}", socket.display())
    };
    let mut stream = UnixStream::connect(socket).map_err(cannot)?;
    let question = serde_json::to_string(what).map_err(|error| error.to_string())?;
    writeln!(stream, "{question}").map_err(cannot)?;
    let line = read_line(&stream).map_err(cannot)?;
    match serde_json::from_str(&line).map_err(|error| format!("the agent's answer: {error}"))? {
        Answer::Done(value) => {
            serde_json::from_value(value).map_err(|error| format!("the agent's answer: {error}"))
        }
        Answer::Refused(why) => Err(why),
    }
}
