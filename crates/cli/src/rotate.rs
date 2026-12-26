//! Takes the old key out of everything, and puts the new one in its place.

use std::path::PathBuf;

use anyhow::{Result, ensure};
use retcon_core::Secret;
use retcon_core::wire::{Ask, Hello};
use virtax::{Client, PointState};

use crate::scan::{ask, in_memory};
use crate::store;

pub struct Rotation {
    pub client: Client,
    pub agent: PathBuf,
    pub old: Secret,
    pub new: Secret,
    /// A command that succeeds in a machine that works with the new key.
    pub check: Option<String>,
}

impl Rotation {
    pub fn new(
        client: Client,
        agent: PathBuf,
        old: Secret,
        new: Secret,
        check: Option<String>,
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
        })
    }

    pub async fn run(&self, secret: &str) -> Result<()> {
        // Before anything changes: can the rest be done at all?
        let hello: Hello = ask(&self.agent, &Ask::Hello)?;
        ensure!(
            hello.lacks.is_empty(),
            "the agent lacks {}",
            hello.lacks.join(", ")
        );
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
        let mut failed = self.running().await?;
        for point in self.client.points().list().await? {
            // Only what is whole in the pool can be started and be traced.
            if point.state == PointState::Keeping {
                self.client.point(&point.id).ready().await?;
            }
        }
        let pool = self.traced()?;
        let (repaired, more) = self.points(&pool).await?;
        failed.extend(more);
        let (mut woken, more) = self.sleeping(&pool).await?;
        failed.extend(more);
        failed.extend(self.layers().await?);
        for machine in &mut woken {
            self.keep_clean(machine).await?;
        }
        for fork in &repaired {
            match self.replace(fork).await {
                Ok(new) => println!("  point {}: replaced by {new}", fork.point.id),
                Err(error) => failed.push(format!("point {}: {error:#}", fork.point.id)),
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
            failed.push(format!(
                "{} copies are left on the drive: {}",
                left.copies(),
                why.join("; ")
            ));
        }
        ensure!(failed.is_empty(), "not repaired: {}", failed.join("; "));
        Ok(())
    }

    /// Repairs every machine whose memory is in this worker's, and says which
    /// could not be.
    async fn running(&self) -> Result<Vec<String>> {
        let mut failed = Vec::new();
        for machine in self.client.machines().list().await? {
            let id = machine.id.to_string();
            if !in_memory(machine.phase) || self.seen(&id)?.seen.is_empty() {
                continue;
            }
            match self.repair(&machine).await {
                Ok(done) => println!("  machine {id}: {} copies replaced", done.changed.total()),
                Err(error) => failed.push(format!("machine {id}: {error:#}")),
            }
        }
        Ok(failed)
    }
}
