use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use anyhow::{Context, Result};
use retcon_core::wire::{self, Answer, Ask, Hello};
use serde_json::Value;

/// What an agent needs on its worker.
const NEEDS: [&str; 2] = ["/dev/virtax-control", "/var/lib/virtax/worker/held.json"];

pub fn serve(socket: &Path) -> Result<()> {
    if let Some(directory) = socket.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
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
        std::thread::spawn(move || {
            if let Err(error) = talk(stream) {
                eprintln!("a question was not answered: {error:#}");
            }
        });
    }
    Ok(())
}

fn talk(mut stream: UnixStream) -> Result<()> {
    let line = retcon_core::Zeroizing::new(wire::read_line(&stream)?);
    // The error of a question that cannot be read could quote a key in it.
    let answer = match serde_json::from_str(&line) {
        Ok(ask) => {
            answer(ask).map_or_else(|error| Answer::Refused(format!("{error:#}")), Answer::Done)
        }
        Err(_) => {
            Answer::Refused("the question cannot be read: is the agent as new as retcon?".into())
        }
    };
    writeln!(stream, "{}", serde_json::to_string(&answer)?)?;
    Ok(())
}

fn answer(ask: Ask) -> Result<Value> {
    Ok(match ask {
        Ask::Hello => serde_json::to_value(hello())?,
    })
}

fn hello() -> Hello {
    Hello {
        version: env!("CARGO_PKG_VERSION").into(),
        host: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_default()
            .trim()
            .into(),
        lacks: NEEDS
            .iter()
            .filter(|path| !Path::new(path).exists())
            .map(|path| (*path).into())
            .collect(),
    }
}
