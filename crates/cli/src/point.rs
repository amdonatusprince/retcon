//! Repairs what is saved. Virtax never changes a point, so a machine is started
//! from it, repaired, and later saved again in the point's place.

use anyhow::{Context, Result, bail, ensure};
use retcon_core::wire::Traced;
use virtax::{Block, Egress, Machine, Net, NetworkId, Point, PointId, PointState, RemoveDisks};

use crate::guard::REVOKED;
use crate::machine::arrive;
use crate::map::Map;
use crate::rotate::Rotation;
use crate::scan::suspects;

/// On all that Retcon makes for a rotation: the point it is for.
pub const LABEL: &str = "retcon-point";

/// On what was repaired: the key it has now, by the start of its hash. A
/// machine passes it on to its points, and a point to its machines.
pub const ROTATED: &str = "retcon-rotated";
/// On a point that took the place of another: which. It is in no way special.
pub const REPLACES: &str = "retcon-replaces";

/// A machine started from a point, which it will replace.
pub struct Fork {
    pub point: Point,
    pub machine: Machine,
}

impl Rotation {
    /// Starts a machine from the point on networks of its own, with no way
    /// out: its programs must not send an email or take a payment twice.
    pub async fn fork(&self, point: &Point) -> Result<Fork> {
        let id = point.id.as_str();
        let boot = point.disk("boot").context("the point has no boot disk")?;
        let boot = self
            .client
            .disk(boot)
            .copy()
            .name(id)
            .label(LABEL, id)
            .wait()
            .await?;
        let mut create = self
            .client
            .machines()
            .create_from_point(&point.id, &boot.id);
        create = create.name(format!("repair of {id}")).label(LABEL, id);
        for block in point.shape.blocks().filter(|block| !block.is_boot()) {
            let disk = point
                .disk(&block.name)
                .with_context(|| format!("the point lacks its disk {}", block.name))?;
            let copy = self
                .client
                .disk(disk)
                .copy()
                .name(id)
                .label(LABEL, id)
                .wait()
                .await?;
            let mut copied = Block::new(&block.name, &copy.id);
            copied.mount_at.clone_from(&block.mount_at);
            create = create.block(copied);
        }
        for net in point.shape.nets() {
            let network = self
                .client
                .networks()
                .create()
                .name(format!("repair of {id}"))
                .label(LABEL, id)
                .await?;
            create = create.net(Net::new(&net.name, &network.id).egress(Egress::Nothing));
        }
        let machine = arrive("starting a machine from it", create.wait()).await?;
        Ok(Fork {
            point: point.clone(),
            machine,
        })
    }

    /// Saves the repaired machine in the point's place. The old point goes only
    /// once the new one is whole, so that its state is never in memory alone.
    pub async fn replace(&self, fork: &Fork) -> Result<PointId> {
        let seen = self.seen(fork.machine.id.as_str())?;
        ensure!(
            seen.is_clean(),
            "its repaired copy still has the old key in {} layers",
            seen.layers.len()
        );
        let handle = self.client.machine(&fork.machine);
        arrive("pausing", handle.pause().wait()).await?;
        // What a machine made from the new point may send out by default is
        // what the old one let out. The copy itself is paused meanwhile.
        for net in fork.point.shape.nets() {
            handle.egress(&net.name, net.egress.clone()).await?;
        }
        // Exactly the old one's: else it would have those of the copy, and so
        // would every machine made from it.
        let labels = fork
            .point
            .labels
            .iter()
            .filter(|(key, _)| ![REPLACES, REVOKED, ROTATED].contains(&key.as_str()));
        let capture = handle
            .capture()
            .name(&fork.point.name)
            .tags(fork.point.tags.clone());
        let new = capture
            .labels(labels)
            .label(REPLACES, fork.point.id.as_str());
        let new = new.label(ROTATED, self.new.fingerprint()).wait().await;
        for net in fork.point.shape.nets() {
            handle.egress(&net.name, Egress::Nothing).await?;
        }
        let new = new.context("saving the repaired copy")?;
        self.client
            .point(&fork.point.id)
            .remove()
            .await
            .context("removing the old point")?;
        if let Some(pinned) = &fork.point.pinned {
            let mut pin = self.client.point(&new.id).pin();
            for worker in pinned.to.iter().flatten() {
                pin = pin.on(worker.clone());
            }
            pin.await
                .context("pinning the new point as the old one was")?;
        }
        Ok(new.id)
    }

    /// Removes a machine made for a repair, with all that was made for it.
    pub async fn discard(&self, machine: &Machine) -> Result<()> {
        let label = machine.labels.get(LABEL);
        if label.is_none() {
            bail!("machine {} was not made by Retcon", machine.id);
        }
        let handle = self.client.machine(machine);
        arrive("stopping the repaired copy", handle.stop().force().wait()).await?;
        handle.remove().disks(RemoveDisks::All).await?;
        let networks: Vec<NetworkId> = machine
            .shape
            .nets()
            .map(|net| net.network.clone())
            .collect();
        for network in networks {
            self.client.network(&network).remove().await?;
        }
        Ok(())
    }

    /// Repairs every point that has the key, each in a machine that is kept for
    /// now. A point that could not be repaired is left alone.
    pub async fn points(&self, pool: &Traced) -> Result<Vec<Fork>> {
        let map = Map::read(&self.client).await?;
        let ids: Vec<String> = map
            .points
            .iter()
            .map(|point| point.id.to_string())
            .collect();
        let suspects = suspects(&map, pool, &ids);
        let mut forks = Vec::new();
        for point in map
            .points
            .iter()
            .filter(|point| suspects.contains(&point.id.to_string()))
        {
            match self.point(point).await {
                Ok(Some(fork)) => {
                    println!("  point {}: repaired in {}", point.id, fork.machine.id);
                    forks.push(fork);
                }
                Ok(None) => println!("  point {}: does not have the key", point.id),
                Err(error) => self.problem(format!("point {}: {error:#}", point.id)),
            }
        }
        Ok(forks)
    }

    async fn point(&self, point: &Point) -> Result<Option<Fork>> {
        if let PointState::Failed { why } = &point.state {
            bail!("the cluster could not save it: {why}");
        }
        let fork = self.fork(point).await?;
        // Its layers too: what the machine no longer sees is still saved.
        let done = self.repair_if_needed(&fork.machine).await;
        if let Ok(true) = done {
            return Ok(Some(fork));
        }
        self.discard(&fork.machine)
            .await
            .context("removing the copy made for the repair")?;
        done.map(|_| None)
    }

    /// Whether the machine had the key, in its memory, its layers or its files.
    pub async fn repair_if_needed(&self, machine: &Machine) -> Result<bool> {
        let had = !self.seen(machine.id.as_str())?.is_clean();
        let done = self.repair(machine).await?;
        let files = done
            .files
            .as_ref()
            .is_some_and(|files| !files.changed.is_empty() || !files.left.is_empty());
        if had || files {
            println!("  machine {}: {done}", machine.id);
            if !machine.labels.contains_key(LABEL) {
                self.report().machines.insert(machine.id.to_string(), done);
                let labels = machine.labels.iter().filter(|(key, _)| *key != ROTATED);
                let update = self.client.machine(machine).update().labels(labels);
                update.label(ROTATED, self.new.fingerprint()).await?;
            }
        }
        Ok(had || files)
    }
}
