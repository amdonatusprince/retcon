//! Takes the old key out of everything, and puts the new one in its place.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use anyhow::{Result, ensure};
use retcon_core::Secret;
use retcon_core::wire::{Ask, GUEST, Hello, Traced};
use virtax::{Client, PointState};

use crate::journal::Journal;
use crate::scan::{ask, in_memory};
use crate::store;

pub struct Rotation {
    pub client: Client,
    pub agent: PathBuf,
    pub old: Secret,
    pub new: Secret,
    /// A command that succeeds in a machine that works with the new key.
    pub check: Option<String>,
    /// Whether machines here can be given the guest service.
    pub has_guest: bool,
    pub journal: Journal,
    problems: Mutex<Vec<String>>,
}

impl Rotation {
    pub fn new(
        client: Client,
        agent: PathBuf,
        old: Secret,
        new: Secret,
        check: Option<String>,
        journal: Journal,
    ) -> Result<Self> {
        ensure!(old != new, "the old key and the new one are the same");
        let (was, is) = (old.bytes().len(), new.bytes().len());
        ensure!(
            was == is,
            "the old key has {was} bytes and the new one {is}: they must be as long"
        );
        Ok(Self {
            client,
            agent,
            old,
            new,
            check,
            has_guest: false,
            journal,
            problems: Mutex::default(),
        })
    }

    pub async fn run(&mut self, secret: &str) -> Result<()> {
        // Before anything changes: can the rest be done at all?
        let hello: Hello = ask(&self.agent, &Ask::Hello)?;
        ensure!(
            hello.lacks.is_empty(),
            "the agent lacks {}",
            hello.lacks.join(", ")
        );
        self.recover().await?;
        let services = self.client.guest_services().list().await?;
        self.has_guest = services.iter().any(|service| service.name == GUEST);
        let secret = store::resolve(&self.client, secret).await?;
        println!(
            "rotating {} to {}",
            self.old.fingerprint(),
            self.new.fingerprint()
        );
        store::set(&self.client, &secret, &self.new).await?;
        println!("  {secret} holds the new key");
        // From here on the old key is refused, as if its issuer had revoked it.
        ask::<()>(
            &self.agent,
            &Ask::Accept {
                sha256: self.new.sha256(),
            },
        )?;
        let first = self.traced()?;
        self.running(&first).await?;
        for point in self.client.points().list().await? {
            // Only what is whole in the pool can be started and be traced.
            if point.state == PointState::Keeping {
                self.client.point(&point.id).ready().await?;
            }
        }
        let pool = self.traced()?;
        let repaired = self.points(&pool).await?;
        let mut woken = self.sleeping(&pool).await?;
        self.layers().await?;
        for machine in &mut woken {
            self.keep_clean(machine).await?;
        }
        for fork in &repaired {
            match self.replace(fork).await {
                Ok(new) => println!("  point {}: replaced by {new}", fork.point.id),
                Err(error) => self.problem(format!("point {}: {error:#}", fork.point.id)),
            }
        }
        // The copies stay for now: what they have can be cleared at once.
        let (_, why) = self.wipe().await?;
        for fork in &repaired {
            self.discard(&fork.machine).await?;
        }
        for machine in &woken {
            self.settle(machine).await?;
            println!("  machine {}: sleeps again", machine.machine.id);
        }
        let left = self.traced()?;
        if !left.is_clean() {
            self.problem(format!(
                "{} copies are left on the drive: {}",
                left.copies(),
                why.join("; ")
            ));
        }
        let problems =
            std::mem::take(&mut *self.problems.lock().unwrap_or_else(PoisonError::into_inner));
        ensure!(
            problems.is_empty(),
            "not all is repaired:\n  {}",
            problems.join("\n  ")
        );
        Ok(())
    }

    /// Something that is left to the operator. The rotation goes on.
    pub fn problem(&self, what: String) {
        println!("  ! {what}");
        self.problems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }

    /// Repairs every machine whose memory is in this worker's.
    async fn running(&self, pool: &Traced) -> Result<()> {
        // A key that is only in a file is in no memory: then all are asked.
        let on_a_disk = pool.segments.iter().any(|segment| segment.kind.is_disk());
        for machine in self.client.machines().list().await? {
            let id = machine.id.as_str();
            if !in_memory(machine.phase) || self.seen(id)?.seen.is_empty() && !on_a_disk {
                continue;
            }
            if let Err(error) = self.repair_if_needed(&machine).await {
                self.problem(format!("machine {id}: {error:#}"));
            }
        }
        Ok(())
    }
}
