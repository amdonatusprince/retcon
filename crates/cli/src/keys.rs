//! Reads keys from files, never from arguments: those are seen by every user
//! of the host, and stay in the shell's history.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use retcon_core::{Secret, Zeroizing};

pub fn read(path: &Path) -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::new());
    if path == Path::new("-") {
        std::io::stdin()
            .read_to_end(&mut bytes)
            .context("reading a key from standard input")?;
    } else {
        *bytes = std::fs::read(path)
            .with_context(|| format!("reading a key from {}", path.display()))?;
    }
    // An editor ends a file with a newline, which is not the key's.
    let key = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    Secret::new(key).map_err(anyhow::Error::msg)
}
