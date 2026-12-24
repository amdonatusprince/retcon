//! What the worker keeps on disk about the machines it has.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use serde::Deserialize;

pub const FILE: &str = "/var/lib/virtax/worker/held.json";

#[derive(Debug, Deserialize)]
pub struct Machine {
    pub regions: Vec<Region>,
    /// Its network devices on this host.
    pub taps: Vec<String>,
    /// Its disks.
    #[serde(default)]
    pub volumes: Vec<String>,
}

/// A piece of a machine's memory, and the layers under it.
#[derive(Debug, Deserialize)]
pub struct Region {
    pub name: String,
    pub size: u64,
    pub under: Vec<String>,
}

pub type Machines = BTreeMap<String, Machine>;

/// None yet on a worker that never had a machine: then there is no file.
pub fn machines() -> Result<Machines> {
    match std::fs::read(FILE) {
        Ok(text) => serde_json::from_slice(&text).with_context(|| format!("reading {FILE}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Machines::new()),
        Err(error) => Err(error).with_context(|| format!("reading {FILE}")),
    }
}

pub fn machine(id: &str) -> Result<Machine> {
    machines()?
        .remove(id)
        .with_context(|| format!("machine {id} does not run on this worker"))
}
