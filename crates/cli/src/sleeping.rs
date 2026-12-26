//! Repairs machines that sleep. Their memory is in the pool only, so each is
//! woken for its repair, without a way out, and goes back to sleep at the end.

use anyhow::{Context, Result, ensure};
use retcon_core::wire::Traced;
use virtax::{Egress, Machine, Phase, PointId};

use crate::machine::arrive;
use crate::map::Map;
use crate::rotate::Rotation;
use crate::scan::suspects;

/// A machine that slept, and is paused for as long as the rotation goes on.
pub struct Woken {
    /// As it was: what its nets let out, among others.
    pub machine: Machine,
    /// Keeps its state while the machine is in memory alone.
    kept: PointId,
}

impl Rotation {
    /// Wakes and repairs every sleeping machine that may have the key.
    pub async fn sleeping(&self, pool: &Traced) -> Result<(Vec<Woken>, Vec<String>)> {
        let map = Map::read(&self.client).await?;
        let (mut woken, mut failed) = (Vec::new(), Vec::new());
        let asleep = map
            .machines
            .iter()
            .filter(|machine| machine.phase == Phase::Hibernated);
        let ids: Vec<String> = asleep
            .clone()
            .map(|machine| machine.id.to_string())
            .collect();
        let suspects = suspects(&map, pool, &ids);
        for machine in asleep.filter(|machine| suspects.contains(&machine.id.to_string())) {
            match self.wake(machine).await {
                Ok(Some(one)) => {
                    println!("  machine {}: woken and repaired", machine.id);
                    woken.push(one);
                }
                Ok(None) => println!(
                    "  machine {}: does not have the key, and sleeps on",
                    machine.id
                ),
                Err(error) => failed.push(format!("machine {}: {error:#}", machine.id)),
            }
        }
        Ok((woken, failed))
    }

    /// Lets nothing out through a machine's nets.
    async fn shut(&self, machine: &Machine) -> Result<()> {
        for net in machine.shape.nets() {
            self.client
                .machine(machine)
                .egress(&net.name, Egress::Nothing)
                .await?;
        }
        Ok(())
    }

    async fn wake(&self, machine: &Machine) -> Result<Option<Woken>> {
        // Before it wakes: it must not work on until it is back in its sleep.
        self.shut(machine).await?;
        let done = self.wake_and_repair(machine).await;
        if !matches!(done, Ok(Some(_))) {
            self.back_to_sleep(machine)
                .await
                .context("putting it back to sleep")?;
        }
        done
    }

    async fn wake_and_repair(&self, machine: &Machine) -> Result<Option<Woken>> {
        let handle = self.client.machine(machine);
        let awake = arrive("waking", handle.wake().wait()).await?;
        if self.seen(machine.id.as_str())?.is_clean() {
            return Ok(None);
        }
        self.repair(&awake).await?;
        arrive("pausing", handle.pause().wait()).await?;
        let kept = self.passing(&awake).await?.id;
        Ok(Some(Woken {
            machine: machine.clone(),
            kept,
        }))
    }

    /// Hibernates it, and only then lets it out again as before.
    async fn back_to_sleep(&self, machine: &Machine) -> Result<()> {
        let handle = self.client.machine(machine);
        let phase = handle.get().await?.phase;
        if phase != Phase::Hibernated {
            ensure!(
                matches!(phase, Phase::Running | Phase::Paused),
                "it is {phase} now"
            );
            arrive("hibernating", handle.hibernate().wait()).await?;
        }
        for net in machine.shape.nets() {
            handle.egress(&net.name, net.egress.clone()).await?;
        }
        Ok(())
    }

    /// Once its layers are clean: a point without the old key in place of the
    /// one that has it.
    pub async fn keep_clean(&self, woken: &mut Woken) -> Result<()> {
        let clean = self.passing(&woken.machine).await?.id;
        let had = std::mem::replace(&mut woken.kept, clean);
        self.client.point(&had).remove().await?;
        Ok(())
    }

    /// Ends the repair of a machine that slept.
    pub async fn settle(&self, woken: &Woken) -> Result<()> {
        self.back_to_sleep(&woken.machine).await?;
        self.client.point(&woken.kept).remove().await?;
        Ok(())
    }
}
