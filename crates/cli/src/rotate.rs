//! Takes the old key out of everything, and puts the new one in its place.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Result, ensure};
use retcon_core::Secret;
use retcon_core::wire::{Ask, GUEST, Hello, Traced};
use virtax::{Client, PointState};

use crate::journal::Journal;
use crate::report::Report;
use crate::scan::{ask, in_memory, scan};
use crate::store;

pub struct Rotation {
    pub client: Client,
    pub agent: PathBuf,
    pub old: Secret,
    pub new: Secret,
    /// A command that succeeds in a machine that works with the new key.
    pub check: Option<String>,
    /// A command that makes a request to a machine's host.
    pub knock: Option<String>,
    /// Go on even if the old key is found nowhere.
    pub unseen: bool,
    /// Whether anything was changed yet.
    pub begun: bool,
    /// Whether machines here can be given the guest service.
    pub has_guest: bool,
    pub journal: Journal,
    report: Mutex<Report>,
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
        let report = Report::new(old.fingerprint(), new.fingerprint(), check.is_some());
        Ok(Self {
            client,
            agent,
            old,
            new,
            check,
            knock: None,
            unseen: false,
            begun: false,
            has_guest: false,
            journal,
            report: Mutex::new(report),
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
        // With a mistyped key, a good secret would be overwritten for nothing.
        if !self.unseen {
            ensure!(
                scan(&self.client, &self.agent, &self.old)
                    .await?
                    .is_anywhere(),
                "the old key, {}, is nowhere on this worker, so nothing was changed. \
                 Is it the right one? If so, --unseen puts the new one in the store",
                self.old.fingerprint()
            );
        }
        println!(
            "rotating {} to {}",
            self.old.fingerprint(),
            self.new.fingerprint()
        );
        self.report().secret = secret.to_string();
        self.step("the secret store");
        self.begun = true;
        store::set(&self.client, &secret, &self.new).await?;
        println!("  {secret} holds the new key");
        // From here on the old key is refused, as if its issuer had revoked it.
        ask::<()>(
            &self.agent,
            &Ask::Accept {
                sha256: self.new.sha256(),
            },
        )?;
        self.step("running machines");
        let first = self.traced()?;
        self.report().on_the_drive = first.copies();
        self.running(&first).await?;
        for point in self.client.points().list().await? {
            // Only what is whole in the pool can be started and be traced.
            if point.state == PointState::Keeping {
                self.client.point(&point.id).ready().await?;
            }
        }
        self.step("points");
        let pool = self.traced()?;
        let repaired = self.points(&pool).await?;
        self.step("sleeping machines");
        let mut woken = self.sleeping(&pool).await?;
        self.step("layers under the machines");
        self.layers().await?;
        for machine in &mut woken {
            self.keep_clean(machine).await?;
        }
        self.step("new points in place of the old");
        for fork in &repaired {
            match self.replace(fork).await {
                Ok(new) => {
                    println!("  point {}: replaced by {new}", fork.point.id);
                    self.report()
                        .points
                        .insert(fork.point.id.to_string(), new.to_string());
                }
                Err(error) => self.problem(format!("point {}: {error:#}", fork.point.id)),
            }
        }
        // The copies stay for now: what they have can be cleared at once.
        self.step("the drive");
        let (_, why) = self.wipe().await?;
        for fork in &repaired {
            self.discard(&fork.machine).await?;
        }
        for machine in &woken {
            self.settle(machine).await?;
            println!("  machine {}: sleeps again", machine.machine.id);
        }
        if let Some(command) = &self.knock {
            self.step("requests to those that sleep");
            for woken in &woken {
                let id = &woken.machine.id;
                match self.knock(&woken.machine, command).await {
                    Ok(Some(took)) => {
                        println!(
                            "  machine {id}: woken by a request, which was answered in {:.1} s",
                            took.as_secs_f64()
                        );
                        self.report()
                            .woken
                            .insert(id.to_string(), took.as_secs_f64());
                    }
                    Ok(None) => println!("  machine {id}: no host wakes it"),
                    Err(error) => self.problem(format!("machine {id}: {error:#}")),
                }
            }
        }
        ask::<()>(
            &self.agent,
            &Ask::Revoke {
                key: self.old.clone(),
            },
        )?;
        self.step("the scan after it");
        let after = scan(&self.client, &self.agent, &self.old).await?;
        if !after.pool.is_clean() {
            let copies = after.pool.copies();
            let disks = after
                .pool
                .segments
                .iter()
                .all(|segment| segment.kind.is_disk() && !segment.layer.starts_with("image-"));
            let mut what = format!("{copies} copies are left on the drive");
            if disks && after.pool.beside.is_empty() && why.is_empty() {
                what += ", in old blocks of disks: a file had the key, and Virtax keeps what a disk's block was before. No machine reads them, and they go with the disk";
            }
            if !why.is_empty() {
                what += &format!(" ({})", why.join("; "));
            }
            self.problem(what);
        }
        let mut report = self.report();
        report.after = Some(after);
        report.end();
        Ok(())
    }

    /// Something that is left to the operator. The rotation goes on.
    pub fn problem(&self, what: String) {
        println!("  ! {what}");
        self.report().problems.push(what);
    }

    pub fn report(&self) -> MutexGuard<'_, Report> {
        self.report.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn step(&self, name: &'static str) {
        println!("{name}");
        self.report().step(name);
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
