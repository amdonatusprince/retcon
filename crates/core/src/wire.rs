//! What the controller and an agent say to each other: one line of JSON each
//! way over a Unix socket that only root can open.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{Found, Secret};

/// Hashes of the keys the witness accepts, a line each. The agent writes it.
pub const ACCEPTED: &str = "/run/retcon/accepted";
pub const SOCKET: &str = "/run/retcon/agent.sock";
/// More than any question or answer: a peer that sends more is refused.
pub const MOST: u64 = 16 << 20;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum Ask {
    /// Which agent this is, and what it can reach.
    Hello,
    /// The memory of a machine: as it sees it, and each layer under it.
    Scan { machine: String, key: Secret },
    /// Put `new` in place of `old` in the memory of a machine, which must be
    /// paused.
    Rewrite {
        machine: String,
        old: Secret,
        new: Secret,
    },
    /// Look for this key from now on: it must not be anywhere.
    Revoke { key: Secret },
    /// Which machines have a revoked key in a layer under their memory.
    Guard,
    /// Have the witness accept this key, and no other.
    Accept { sha256: String },
    /// The layers under each piece of a machine's memory.
    Layers { machine: String },
    /// Zero what is past the end of a layer in the pool. Something must hold
    /// the layer meanwhile.
    ClearEnds { layer: String },
    /// The disk layers that have checkpoint segments, and how many.
    Checkpoints,
    /// These segments of the pool only, and what every one was begun for.
    Watch { key: Secret, segments: Vec<u64> },
    /// The pool, and the worker's own files beside it.
    Trace { key: Secret },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watched {
    /// Copies in the segments asked for.
    pub copies: u64,
    /// What each segment of the pool was last begun for, in their order.
    pub owners: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoked {
    /// The keys looked for, by the start of their hashes.
    pub keys: Vec<String>,
    /// Machine, key, copies.
    pub machines: ByName<ByName<Found>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scanned {
    /// Copies in the memory as the machine sees it now.
    pub seen: Found,
    /// Copies in each layer under it, those it no longer sees too.
    pub layers: ByName<Found>,
}

impl Scanned {
    pub fn is_clean(&self) -> bool {
        self.seen.is_empty() && self.layers.values().all(Found::is_empty)
    }
}

/// A segment of the pool that holds the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub number: u64,
    pub kind: Kind,
    /// The layer it was last begun for. It may be free by now.
    pub layer: String,
    pub copies: Found,
    /// The machines on this worker that have the layer. With none, the segment
    /// is free, or a point's: Virtax does not say which on the worker.
    pub machines: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    DiskLog,
    DiskMap,
    Memory,
    State,
    Checkpoint,
    /// Never used, or no segment of Virtax's.
    None,
}

impl Kind {
    pub fn is_disk(self) -> bool {
        matches!(self, Self::DiskLog | Self::DiskMap)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traced {
    pub segments: Vec<Segment>,
    /// The worker's own files beside the pool that hold the key.
    pub beside: ByName<Found>,
}

impl Traced {
    pub fn is_clean(&self) -> bool {
        self.segments.is_empty() && self.beside.is_empty()
    }

    pub fn copies(&self) -> u64 {
        let segments = self.segments.iter().map(|segment| segment.copies.total());
        segments.chain(self.beside.values().map(Found::total)).sum()
    }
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

/// The name the cluster's configuration must give the guest service.
pub const GUEST: &str = "retcon-guest";
/// Its operation: a `Files` as JSON, answered with a `Fixed`.
pub const FIX: &str = "/retcon.guest.Files/Fix";

/// Put `new` in place of `old` in every text file of the machine.
#[derive(Debug, Serialize, Deserialize)]
pub struct Files {
    pub old: Secret,
    pub new: Secret,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fixed {
    pub changed: ByName<Found>,
    /// Files that hold the key and were left alone, with why.
    pub left: ByName<String>,
    /// The moments Virtax told the service of since it started.
    pub moments: Vec<String>,
}

impl Fixed {
    /// Whether a file had the key.
    pub fn is_any(&self) -> bool {
        !self.changed.is_empty() || !self.left.is_empty()
    }
}

/// A protobuf message of one field, `bytes json = 1`.
pub fn pack(json: &[u8]) -> Vec<u8> {
    let mut message = vec![0x0A];
    let mut left = json.len();
    while left >= 0x80 {
        message.push(left as u8 | 0x80);
        left >>= 7;
    }
    message.push(left as u8);
    message.extend_from_slice(json);
    message
}

pub fn unpack(message: &[u8]) -> Option<&[u8]> {
    let mut len = 0;
    let rest = message.strip_prefix(&[0x0A])?;
    for (at, byte) in rest.iter().enumerate().take(5) {
        len |= usize::from(byte & 0x7F) << (7 * at);
        if byte & 0x80 == 0 {
            return rest.get(at + 1..).filter(|json| json.len() == len);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_read_as_it_was_packed() {
        for len in [0, 1, 127, 128, 300, 70_000] {
            let json = vec![b'x'; len];
            assert_eq!(unpack(&pack(&json)), Some(&json[..]));
        }
        assert_eq!(pack(b"hello"), b"\x0a\x05hello");
        assert_eq!(unpack(b"\x0a\x05hell"), None);
    }
}
