//! Takes the old key out of the layers under machines' memory.
//!
//! A rewrite changes the machine's own, topmost layer. The pages it replaced
//! are still in a layer below, where the machine no longer sees them. Only
//! Virtax can remove one: it merges a machine's layers into a new one, of what
//! the machine still sees, when a capture finds
//!  - more than 8 that no other machine and no point has, or
//!  - 32 that no other machine has. Points may have those.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use retcon_core::wire::{Ask, Scanned};
use virtax::{Machine, MachineId, Phase, Point};

use crate::machine::arrive;
use crate::point::LABEL;
use crate::rotate::Rotation;
use crate::scan::{ask, in_memory};

/// Captures until Virtax must have merged a machine's layers, with some spare.
const FEW: usize = 12;
const MANY: usize = 40;
/// A merge follows its capture by a few seconds.
const MERGE: Duration = Duration::from_secs(40);

fn dirty(scanned: &Scanned) -> BTreeSet<String> {
    scanned
        .layers
        .iter()
        .filter(|(_, found)| !found.is_empty())
        .map(|(layer, _)| layer.clone())
        .collect()
}

impl Rotation {
    /// Cleans the layers of every machine here.
    pub async fn layers(&self) -> Result<()> {
        // Twice at most: a request may wake one that sleeps for another's sake.
        let mut tried: BTreeMap<MachineId, u32> = BTreeMap::new();
        loop {
            let mut machines: Vec<Machine> = self.client.machines().list().await?;
            machines.retain(|machine| in_memory(machine.phase));
            // The operator's machines first: while one is cleaned, others with
            // the same layers must sleep, and then only copies made here do.
            machines.sort_by_key(|machine| machine.labels.contains_key(LABEL));
            let mut next = None;
            for machine in machines
                .iter()
                .filter(|machine| tried.get(&machine.id).is_none_or(|times| *times < 2))
            {
                let layers = dirty(&self.seen(machine.id.as_str())?);
                if !layers.is_empty() {
                    next = Some((machine, layers));
                    break;
                }
            }
            let Some((machine, layers)) = next else {
                return Ok(());
            };
            let again = tried.entry(machine.id.clone()).or_default();
            *again += 1;
            let last = *again == 2;
            let mut sharing = Vec::new();
            for other in machines.iter().filter(|other| other.id != machine.id) {
                let under: Vec<Vec<String>> = self.under(other)?;
                if under.iter().flatten().any(|layer| layers.contains(layer)) {
                    sharing.push(other);
                }
            }
            match self.alone(machine, &sharing).await {
                Ok(captures) => println!(
                    "  machine {}: layers clean after {captures} captures",
                    machine.id
                ),
                Err(error) if last => {
                    self.problem(format!("the layers of machine {}: {error:#}", machine.id));
                }
                Err(error) => println!("  machine {}: once more, as {error:#}", machine.id),
            }
        }
    }

    pub fn under(&self, machine: &Machine) -> Result<Vec<Vec<String>>> {
        ask(
            &self.agent,
            &Ask::Layers {
                machine: machine.id.to_string(),
            },
        )
    }

    /// Cleans one machine's layers while those that share them sleep.
    async fn alone(&self, machine: &Machine, sharing: &[&Machine]) -> Result<usize> {
        let mut asleep = Vec::new();
        let mut done = Ok(0);
        for other in sharing {
            println!(
                "  machine {}: asleep for as long as {} is cleaned",
                other.id, machine.id
            );
            asleep.push((other, self.journal.remember(other)?));
            if let Err(error) = arrive(
                "hibernating",
                self.client.machine(*other).hibernate().wait(),
            )
            .await
            {
                done = Err(error);
                break;
            }
        }
        if done.is_ok() {
            done = self.deepen(machine, !sharing.is_empty()).await;
        }
        // Whatever came of it, they wake.
        for (other, noted) in asleep {
            let handle = self.client.machine(*other);
            if handle.get().await?.phase == Phase::Hibernated {
                arrive("waking", handle.wake().wait())
                    .await
                    .with_context(|| format!("machine {}", other.id))?;
                if other.phase == Phase::Paused {
                    arrive("pausing", handle.pause().wait()).await?;
                }
            }
            if noted {
                self.journal.forget(other.id.as_str())?;
            }
        }
        done
    }

    /// A point that is only a means, and is removed again.
    pub async fn passing(&self, machine: &Machine) -> Result<Point> {
        let capture = self.client.machine(machine).capture();
        let point = capture
            .name("retcon, passing")
            .label(LABEL, "passing")
            .wait()
            .await?;
        Ok(point)
    }

    async fn deepen(&self, machine: &Machine, shared: bool) -> Result<usize> {
        // A point of the operator's may have the layers too.
        let points = self.client.points().list().await?;
        let held = shared || !points.is_empty();
        let mut kept = Vec::new();
        let done = self.captures(machine, held, &mut kept).await;
        for point in kept {
            self.client.point(&point).remove().await?;
        }
        done
    }

    async fn captures(
        &self,
        machine: &Machine,
        held: bool,
        kept: &mut Vec<virtax::PointId>,
    ) -> Result<usize> {
        let id = machine.id.as_str();
        let depth = || -> Result<usize> {
            Ok(self.under(machine)?.iter().map(Vec::len).max().unwrap_or(0))
        };
        let (mut turn, mut before) = (0, depth()?);
        while turn < if held { MANY } else { FEW } {
            turn += 1;
            let point = self.passing(machine).await?;
            match held {
                true => kept.push(point.id),
                false => drop(self.client.point(&point.id).remove().await?),
            }
            let now = depth()?;
            // Fewer than before: they were merged.
            if now < before && dirty(&self.seen(id)?).is_empty() {
                return Ok(turn);
            }
            before = now;
        }
        let end = tokio::time::Instant::now() + MERGE;
        while tokio::time::Instant::now() < end {
            if dirty(&self.seen(id)?).is_empty() {
                return Ok(turn);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let left = dirty(&self.seen(id)?);
        ensure!(
            left.is_empty(),
            "{} still have the old key after {turn} captures: does a point have them?",
            left.len()
        );
        Ok(turn)
    }
}
