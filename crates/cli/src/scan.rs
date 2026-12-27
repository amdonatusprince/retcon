//! Where a key is, over the whole worker.

use std::fmt;
use std::path::Path;

use anyhow::Result;
use retcon_core::wire::{self, Ask, ByName, Kind, Scanned, Traced};
use retcon_core::{Found, Secret};
use serde::Serialize;
use virtax::{Client, Phase};

use crate::map::Map;

#[derive(Default, Serialize)]
pub struct Findings {
    /// The key looked for, by the start of its hash.
    pub key: String,
    /// The memory of each machine that is in this worker's memory.
    pub machines: ByName<Scanned>,
    pub pool: Traced,
    /// Points that may hold the key, as something saved does. Only a start from
    /// one tells for certain.
    pub points: Vec<String>,
    /// Sleeping machines of which the same is true.
    pub asleep: Vec<String>,
    /// Machines another worker has, which this agent cannot read.
    pub elsewhere: Vec<String>,
}

impl Findings {
    pub fn is_clean(&self) -> bool {
        !self.is_anywhere() && self.elsewhere.is_empty()
    }
}

impl Findings {
    /// Whether a copy was found, wherever.
    pub fn is_anywhere(&self) -> bool {
        !self.pool.is_clean() || !self.machines.values().all(Scanned::is_clean)
    }
}

/// Whether the machine's memory is in a worker's, and not in the pool only.
pub fn in_memory(phase: Phase) -> bool {
    matches!(phase, Phase::Running | Phase::Paused)
}

pub fn ask<T: serde::de::DeserializeOwned>(agent: &Path, what: &Ask) -> Result<T> {
    wire::ask(agent, what).map_err(anyhow::Error::msg)
}

pub async fn scan(client: &Client, agent: &Path, key: &Secret) -> Result<Findings> {
    let map = Map::read(client).await?;
    let pool: Traced = ask(agent, &Ask::Trace { key: key.clone() })?;
    let points: Vec<String> = map
        .points
        .iter()
        .map(|point| point.id.to_string())
        .collect();
    let asleep = map
        .machines
        .iter()
        .filter(|machine| machine.phase == Phase::Hibernated);
    let asleep: Vec<String> = asleep.map(|machine| machine.id.to_string()).collect();
    let mut findings = Findings {
        key: key.fingerprint(),
        machines: ByName::new(),
        points: suspects(&pool, &points),
        asleep: suspects(&pool, &asleep),
        pool,
        elsewhere: Vec::new(),
    };
    for machine in map
        .machines
        .iter()
        .filter(|machine| in_memory(machine.phase))
    {
        let id = machine.id.to_string();
        match wire::ask(
            agent,
            &Ask::Scan {
                machine: id.clone(),
                key: key.clone(),
            },
        ) {
            Ok(scanned) => {
                findings.machines.insert(id, scanned);
            }
            Err(why) if why.contains("does not run on this worker") => findings.elsewhere.push(id),
            Err(why) => anyhow::bail!(why),
        }
    }
    Ok(findings)
}

/// Which points or sleeping machines can hold the key: all of them, if a layer
/// has it. What a machine was started from is not told once it runs, so nothing
/// rules out that a point has a layer of another machine's.
pub fn suspects(pool: &Traced, of: &[String]) -> Vec<String> {
    let mut layers = pool.segments.iter().map(|segment| segment.kind);
    match layers.any(|kind| kind.is_disk() || matches!(kind, Kind::Memory | Kind::State)) {
        true => of.to_vec(),
        false => Vec::new(),
    }
}

impl fmt::Display for Findings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let forms = |found: &Found| {
            let each = found
                .0
                .iter()
                .map(|(form, copies)| format!("{copies} {}", format!("{form:?}").to_lowercase()));
            each.collect::<Vec<_>>().join(", ")
        };
        writeln!(f, "key {}", self.key)?;
        for (machine, scanned) in &self.machines {
            let layers = scanned
                .layers
                .values()
                .filter(|found| !found.is_empty())
                .count();
            match (scanned.seen.is_empty(), layers) {
                (true, 0) => writeln!(f, "  {machine}: clean")?,
                (true, _) => writeln!(
                    f,
                    "  {machine}: not in use, but in {layers} memory layers under it"
                )?,
                (false, _) => writeln!(
                    f,
                    "  {machine}: in use ({}), and in {layers} memory layers under it",
                    forms(&scanned.seen)
                )?,
            }
        }
        for point in self.points.iter().chain(&self.asleep) {
            writeln!(f, "  {point}: may hold it")?;
        }
        for segment in &self.pool.segments {
            let kind = format!("{:?}", segment.kind).to_lowercase();
            writeln!(
                f,
                "  drive, segment {}: {} ({kind} {})",
                segment.number,
                forms(&segment.copies),
                segment.layer
            )?;
        }
        for (file, found) in &self.pool.beside {
            writeln!(f, "  {file}: {}", forms(found))?;
        }
        for machine in &self.elsewhere {
            writeln!(f, "  {machine}: not looked at, it runs on another worker")?;
        }
        match self.is_clean() {
            true => writeln!(f, "the key is nowhere on this worker"),
            false => writeln!(f, "the key is still here"),
        }
    }
}
