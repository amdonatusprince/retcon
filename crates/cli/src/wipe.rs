//! Overwrites what is left of the old key in the pool.
//!
//! Virtax does not wipe a segment it frees, and a layer saved into it later
//! writes only what it needs. So old bytes are in two places:
//!
//!  - free segments. Virtax gives out the lowest free one first, so scratch
//!    machines that write random data to their disks fill them from the bottom
//!    up. Two segments of every disk are for its checkpoints and stay nearly
//!    empty. So a first disk takes the low segments, a second gets its
//!    checkpoints above them, and then fills what the first had.
//!  - the unwritten end of a segment that a clean layer has now. The agent
//!    zeroes it, while a point or a machine holds the layer. A disk that is in
//!    use must be captured first: that freezes its layer. It gives the disk
//!    new checkpoints too, and the next round fills those it had.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use retcon_core::wire::{Ask, ByName, Kind, Traced, Watched};
use virtax::{DiskId, DiskState, Machine, RemoveDisks};

use crate::machine::{SHORT, arrive, run};
use crate::map::Map;
use crate::point::LABEL;
use crate::rotate::Rotation;
use crate::scan::ask;

const IMAGE: &str = "docker.io/library/busybox:1.37";
const SEGMENT_MIB: u64 = 64;
/// As much as a scratch disk has room for.
const MOST_MIB: u64 = 6 << 10;
/// Written at a time. Then the drive is looked at: often less is enough.
const STEP_MIB: u64 = 512;
/// For one such step, on a slow drive.
const WRITE: Duration = Duration::from_secs(600);
/// Pieces of another size each round, so that no segment ends at the same
/// place: one that does not fit leaves the end of a segment as it was.
const PIECES_KIB: [u64; 3] = [64, 36, 20];

/// The disk or machine a layer was begun for.
fn owner_of(layer: &str) -> &str {
    layer.split('.').next().unwrap_or(layer)
}

impl Rotation {
    pub fn traced(&self) -> Result<Traced> {
        ask(
            &self.agent,
            &Ask::Trace {
                key: self.old.clone(),
            },
        )
    }

    /// Overwrites the copies in the pool, and gives what is left with why.
    pub async fn wipe(&self) -> Result<(Traced, Vec<String>)> {
        let left = self.traced()?;
        if left.is_clean() {
            return Ok((left, Vec::new()));
        }
        // Virtax writes the image of the scratch disks into the pool, and frees
        // it with the last of them. This one keeps it through all rounds: else
        // it would take the same segments again each time.
        let kept = self.scratch_disk("retcon wipe, image").await?;
        let done = self.rounds(left).await;
        self.client.disk(&kept).remove().await?;
        done
    }

    async fn rounds(&self, mut left: Traced) -> Result<(Traced, Vec<String>)> {
        let mut why = Vec::new();
        for (round, kib) in PIECES_KIB.into_iter().enumerate() {
            let Some(last) = left.segments.last().map(|segment| segment.number) else {
                break;
            };
            println!(
                "  drive: {} copies in {} segments, up to number {last}",
                left.copies(),
                left.segments.len()
            );
            // Enough if every segment up to the last with a copy is free.
            let mib = ((last + 2 + round as u64) * SEGMENT_MIB).min(MOST_MIB);
            let full = self
                .fill(mib, kib, &left)
                .await
                .context("filling the free segments")?;
            left = self.traced()?;
            let filled = if full { u64::MAX } else { mib / SEGMENT_MIB };
            why = self.clear(&left, filled).await?;
            left = self.traced()?;
        }
        Ok((left, why))
    }

    async fn scratch_disk(&self, name: &str) -> Result<DiskId> {
        let disk = self.client.disks().from_image(IMAGE).name(name);
        Ok(disk.label(LABEL, "scratch").wait().await?.id)
    }

    async fn scratch(&self, name: &str) -> Result<Machine> {
        let disk = self.scratch_disk(name).await?;
        let create = self
            .client
            .machines()
            .create_oci(&disk, virtax::Size::new(1, virtax::Bytes::mib(128)));
        let machine = create
            .name(name)
            .label(LABEL, "scratch")
            .command(["sleep"])
            // Else it would get those of the image too.
            .args(["3600"])
            .wait();
        arrive("starting a scratch machine", machine).await
    }

    /// Writes random data past the page cache, so that each piece is a write
    /// of its own.
    async fn write(&self, machine: &Machine, name: &str, mib: u64, kib: u64) -> Result<()> {
        let count = mib * 1024 / kib;
        let command = format!(
            "dd if=/dev/urandom of=/{name} bs={kib}k count={count} oflag=direct conv=fsync 2>&1"
        );
        let handle = self.client.machine(machine);
        // A machine that has just started may not take commands yet.
        for _ in 0..20 {
            if run(&handle, "true", SHORT).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        run(&handle, &command, WRITE)
            .await
            .with_context(|| format!("writing {mib} MiB"))?;
        Ok(())
    }

    async fn drop_scratch(&self, machine: &Machine) -> Result<()> {
        let handle = self.client.machine(machine);
        // A stop makes the disk whole in the pool, so every byte is written.
        arrive("stopping a scratch machine", handle.stop().wait()).await?;
        handle.remove().disks(RemoveDisks::Boot).await?;
        Ok(())
    }

    fn checkpoints(&self) -> Result<ByName<u64>> {
        ask(&self.agent, &Ask::Checkpoints)
    }

    /// A scratch machine whose disk has its two checkpoint segments already.
    async fn with_checkpoints(&self, name: &str, kib: u64) -> Result<Machine> {
        let before = self.checkpoints()?;
        let machine = self.scratch(name).await?;
        let ready = async {
            self.write(&machine, "first", 160, kib).await?;
            for _ in 0..30 {
                // By how many there are more: a layer's name does not always
                // tell its disk.
                let now = self.checkpoints()?;
                let new = now.iter().map(|(layer, count)| {
                    count.saturating_sub(before.get(layer).copied().unwrap_or(0))
                });
                if new.sum::<u64>() >= 2 {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            anyhow::bail!("a scratch disk took no checkpoint segments")
        };
        match ready.await {
            Ok(()) => Ok(machine),
            Err(error) => {
                self.drop_scratch(&machine).await?;
                Err(error)
            }
        }
    }

    /// Fills free segments from the lowest up. True if none is left below the
    /// last one that has a copy.
    async fn fill(&self, mib: u64, kib: u64, left: &Traced) -> Result<bool> {
        let dirty: Vec<u64> = left.segments.iter().map(|segment| segment.number).collect();
        let last = dirty.last().copied().unwrap_or(0) as usize;
        let watch = || -> Result<Watched> {
            let segments = dirty.clone();
            ask(
                &self.agent,
                &Ask::Watch {
                    key: self.old.clone(),
                    segments,
                },
            )
        };
        let low = self.with_checkpoints("retcon wipe, low", kib).await?;
        let high = self.with_checkpoints("retcon wipe, high", kib).await;
        self.drop_scratch(&low).await?;
        let high = high?;
        // For the segments of the first to be free.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let filled = async {
            let mut before = watch()?;
            for step in 0..mib.div_ceil(STEP_MIB) {
                self.write(&high, &format!("fill{step}"), STEP_MIB, kib)
                    .await?;
                let now = watch()?;
                // The lowest free one is always given out first.
                let taken =
                    (0..now.owners.len()).find(|at| before.owners.get(*at) != now.owners.get(*at));
                if now.copies == 0 || taken.is_some_and(|lowest| lowest > last) {
                    return Ok(true);
                }
                before = now;
            }
            Ok(false)
        }
        .await;
        self.drop_scratch(&high).await?;
        filled
    }

    /// Zeroes the ends of the layers that have a copy past theirs.
    async fn clear(&self, left: &Traced, filled: u64) -> Result<Vec<String>> {
        let mut why = Vec::new();
        let mut held: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let (mut others, mut orphans) = (BTreeSet::new(), BTreeMap::new());
        let disks = self.client.disks().list().await?;
        let disks: BTreeSet<&str> = disks.iter().map(|disk| disk.id.as_str()).collect();
        for segment in left
            .segments
            .iter()
            .filter(|segment| segment.kind != Kind::None)
        {
            match segment.machines.first() {
                Some(machine) => drop(held.entry(machine).or_default().insert(&segment.layer)),
                // An image's layer, or one that outlived the disk it was begun
                // for, says nothing of who has it. But all that was free is
                // overwritten by now: what is still there is not free.
                None if segment.kind.is_disk() && !disks.contains(owner_of(&segment.layer)) => {
                    let all = orphans.entry(segment.layer.as_str()).or_insert(true);
                    *all &= segment.number < filled;
                }
                None => drop(others.insert((segment.kind, segment.layer.as_str()))),
            }
        }
        for (machine, layers) in held {
            let machine = self.client.machine(machine).get().await?;
            // It freezes the disks' layers, and holds them all.
            let point = self.passing(&machine).await?;
            why.extend(
                layers
                    .into_iter()
                    .filter_map(|layer| self.clear_ends(layer).err()),
            );
            self.client.point(&point.id).remove().await?;
        }
        if !orphans.is_empty() {
            let mut copies = Vec::new();
            let held = self.hold_disks(&mut copies).await;
            for (layer, in_use) in orphans {
                match &held {
                    Ok(()) if in_use => why.extend(self.clear_ends(layer).err()),
                    Ok(()) => why.push(format!("{layer}: it cannot be told whether it is free")),
                    Err(error) => why.push(format!("{layer}: {error:#}")),
                }
            }
            for copy in copies {
                self.client.disk(&copy).remove().await?;
            }
        }
        let map = Map::read(&self.client).await?;
        for (kind, layer) in others {
            if let Err(error) = self.clear_unused(&map, kind, layer).await {
                why.push(format!("{layer}: {error:#}"));
            }
        }
        Ok(why)
    }

    /// Copies every disk that no machine has, those of points among them: a copy
    /// has the same layers, so none of them can go while they are changed.
    async fn hold_disks(&self, copies: &mut Vec<DiskId>) -> Result<()> {
        for disk in self.client.disks().list().unused().await? {
            if !disk.labels.contains_key(LABEL) && disk.state == DiskState::Ready {
                let copy = self.client.disk(&disk.id).copy().name("retcon, passing");
                let copy = copy.label(LABEL, "passing").wait().await;
                copies.push(
                    copy.with_context(|| format!("holding disk {}", disk.id))?
                        .id,
                );
            }
        }
        Ok(())
    }

    fn clear_ends(&self, layer: &str) -> Result<(), String> {
        ask::<u64>(
            &self.agent,
            &Ask::ClearEnds {
                layer: layer.into(),
            },
        )
        .map(drop)
        .map_err(|error| format!("{error:#}"))
    }

    /// The same for a layer that no machine here has: a point's, or a disk's.
    /// Free ones are not touched, as they can be given out at any moment.
    async fn clear_unused(&self, map: &Map, kind: Kind, layer: &str) -> Result<()> {
        let owner = owner_of(layer);
        let clear = || self.clear_ends(layer).map_err(anyhow::Error::msg);
        match kind {
            Kind::State => {
                ensure!(
                    map.points.iter().any(|point| point.id.as_str() == layer),
                    "nothing has it: it is free"
                );
                clear()
            }
            Kind::DiskLog | Kind::DiskMap => {
                // A copy has the layers of what it was copied from.
                let copy = self
                    .client
                    .disk(owner)
                    .copy()
                    .name("retcon, passing")
                    .label(LABEL, "passing");
                let copy = copy
                    .wait()
                    .await
                    .context("nothing that can be told has it")?;
                let done = clear();
                self.client.disk(&copy.id).remove().await?;
                done
            }
            Kind::Memory => {
                // The machine's own points first: they are the likeliest.
                let mut points: Vec<_> = map.points.iter().collect();
                points.sort_by_key(|point| point.of.as_str() != owner);
                for point in points {
                    let fork = self.fork(point).await?;
                    let has = self.under(&fork.machine);
                    let done = match has {
                        Ok(under) if under.iter().flatten().any(|each| each == layer) => {
                            clear().map(|()| true)
                        }
                        Ok(_) => Ok(false),
                        Err(error) => Err(error),
                    };
                    self.discard(&fork.machine).await?;
                    if done? {
                        return Ok(());
                    }
                }
                anyhow::bail!("nothing that can be told has it")
            }
            Kind::Checkpoint | Kind::None => anyhow::bail!("nothing here has it: it is free"),
        }
    }
}
