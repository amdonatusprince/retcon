use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use anyhow::{Context, Result};
use retcon_core::wire::{self, Answer, Ask, Hello};
use serde_json::Value;

use crate::{ends, guard, memory, pool, vmm};

/// What an agent needs on its worker.
const NEEDS: [&str; 2] = [memory::CONTROL, pool::ROOT];

pub fn serve(socket: &Path, pool: &Path) -> Result<()> {
    if let Some(directory) = socket.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            // The witness, another user, reads one file in it.
            .mode(0o711)
            .create(directory)?;
    }
    if UnixStream::connect(socket).is_ok() {
        anyhow::bail!("another agent listens on {}", socket.display());
    }
    match std::fs::remove_file(socket) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let listener =
        UnixListener::bind(socket).with_context(|| format!("listening on {}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    println!("retcon-agent listens on {}", socket.display());
    for stream in listener.incoming() {
        let stream = stream?;
        let pool = pool.to_owned();
        std::thread::spawn(move || {
            if let Err(error) = talk(stream, &pool) {
                eprintln!("a question was not answered: {error:#}");
            }
        });
    }
    Ok(())
}

fn talk(mut stream: UnixStream, pool: &Path) -> Result<()> {
    let line = retcon_core::Zeroizing::new(wire::read_line(&stream)?);
    // The error of a question that cannot be read could quote a key in it.
    let answer = match serde_json::from_str(&line) {
        Ok(ask) => answer(ask, pool)
            .map_or_else(|error| Answer::Refused(format!("{error:#}")), Answer::Done),
        Err(_) => {
            Answer::Refused("the question cannot be read: is the agent as new as retcon?".into())
        }
    };
    writeln!(stream, "{}", serde_json::to_string(&answer)?)?;
    Ok(())
}

fn answer(ask: Ask, pool: &Path) -> Result<Value> {
    Ok(match ask {
        Ask::Hello => serde_json::to_value(hello(pool))?,
        Ask::Scan { machine, key } => serde_json::to_value(memory::scan(&machine, &key)?)?,
        Ask::Rewrite { machine, old, new } => {
            serde_json::to_value(vmm::rewrite(&machine, &old, &new)?)?
        }
        Ask::Layers { machine } => serde_json::to_value(memory::layers(&machine)?)?,
        Ask::ClearEnds { layer } => serde_json::to_value(ends::clear(pool, &layer)?)?,
        Ask::Checkpoints => serde_json::to_value(pool::checkpoints(pool)?)?,
        Ask::Revoke { key } => serde_json::to_value(guard::revoke(&key)?)?,
        Ask::Guard => serde_json::to_value(guard::look()?)?,
        Ask::Accept { sha256 } => serde_json::to_value(accept(&sha256)?)?,
        Ask::Watch { key, segments } => serde_json::to_value(pool::watch(pool, &key, &segments)?)?,
        Ask::Trace { key } => serde_json::to_value(pool::trace(pool, &key)?)?,
    })
}

/// Put in place at once, so that the witness never reads half of it.
fn accept(sha256: &str) -> Result<()> {
    let new = format!("{}.new", wire::ACCEPTED);
    std::fs::write(&new, format!("{sha256}\n"))?;
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&new, wire::ACCEPTED).context("telling the witness which key to accept")
}

fn hello(pool: &Path) -> Hello {
    let mut lacks: Vec<String> = NEEDS
        .iter()
        .filter(|path| !Path::new(path).exists())
        .map(|path| (*path).into())
        .collect();
    if let Err(error) = memory::known_module() {
        lacks.push(format!("{error:#}"));
    }
    if !pool.is_file() {
        lacks.push(format!("a pool that is a file: {}", pool.display()));
    }
    Hello {
        version: env!("CARGO_PKG_VERSION").into(),
        host: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_default()
            .trim()
            .into(),
        lacks,
    }
}
