//! What Retcon does to one machine.

use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use retcon_core::Found;
use retcon_core::find::Rewritten;
use retcon_core::wire::{Ask, Fixed, Scanned};
use serde::Serialize;
use tokio_stream::StreamExt;
use virtax::{Arrival, Arriving, Ended, Exec, Kind, Machine, MachineHandle, Phase, Written};

use crate::rotate::Rotation;
use crate::scan::ask;

/// Longer than Virtax takes for any of these steps on a busy worker.
const STEP: Duration = Duration::from_secs(300);

pub async fn arrive(what: &str, step: Arriving) -> Result<Machine> {
    let arrival = tokio::time::timeout(STEP, step)
        .await
        .with_context(|| format!("{what} took too long"))?;
    match arrival.with_context(|| what.to_owned())? {
        Arrival::Arrived(machine) => Ok(machine),
        Arrival::CalledOff { why, .. } => bail!("{what} was called off: {why}"),
        Arrival::Overtaken(machine) => {
            bail!(
                "{what}: someone else wanted machine {} {} meanwhile",
                machine.id,
                machine.wanted
            )
        }
    }
}

/// Enough for a command that answers at once.
pub const SHORT: Duration = Duration::from_secs(60);

/// Runs a command inside the machine, and gives what it wrote.
pub async fn run(machine: &MachineHandle, command: &str, most: Duration) -> Result<String> {
    let exec = Exec::new(["sh", "-c", command]).timeout(most);
    let mut written = machine.exec(exec, tokio_stream::empty()).await?;
    let (mut output, mut errors) = (Vec::new(), Vec::new());
    while let Some(next) = written.next().await {
        match next? {
            Written::Output(bytes) => output.extend(bytes),
            Written::Errors(bytes) => errors.extend(bytes),
            Written::Exited(Ended::Code(0)) => {
                return Ok(String::from_utf8_lossy(&output).into_owned());
            }
            Written::Exited(ended) => bail!(
                "it ended with {ended:?}: {}",
                String::from_utf8_lossy(&errors).trim()
            ),
            _ => {}
        }
    }
    bail!("the machine did not say how it ended")
}

/// What was replaced in a machine.
#[derive(Serialize)]
pub struct Repaired {
    /// Copies in its memory.
    pub memory: u64,
    /// None if its files could not be looked at.
    pub files: Option<Fixed>,
    /// Whether the operator's check succeeded in it.
    pub checked: bool,
}

impl fmt::Display for Repaired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} copies replaced in memory, ", self.memory)?;
        match &self.files {
            None => write!(f, "files not looked at")?,
            Some(files) => {
                let copies: u64 = files.changed.values().map(Found::total).sum();
                write!(f, "{copies} in {} files", files.changed.len())?;
            }
        }
        match self.checked {
            true => write!(f, ", checked"),
            false => write!(f, ", not checked"),
        }
    }
}

impl Rotation {
    pub fn seen(&self, machine: &str) -> Result<Scanned> {
        ask(
            &self.agent,
            &Ask::Scan {
                machine: machine.into(),
                key: self.old.clone(),
            },
        )
    }

    /// Puts the new key in place of the old in a machine's memory, held still
    /// meanwhile, and lets it go on. A machine found paused stays so.
    pub async fn rewrite(&self, machine: &Machine) -> Result<Rewritten> {
        let (id, handle) = (machine.id.to_string(), self.client.machine(machine));
        let runs = machine.phase == Phase::Running;
        let noted = runs && self.journal.remember(machine)?;
        if runs {
            arrive("pausing", handle.pause().wait()).await?;
        }
        let question = Ask::Rewrite {
            machine: id.clone(),
            old: self.old.clone(),
            new: self.new.clone(),
        };
        let done =
            ask::<Rewritten>(&self.agent, &question).and_then(|done| Ok((done, self.seen(&id)?)));
        // Whatever came of it, the machine goes on.
        if runs {
            arrive("resuming", handle.resume().wait()).await?;
        }
        if noted {
            self.journal.forget(&id)?;
        }
        let (done, after) = done?;
        ensure!(
            done.unresolved == 0,
            "{} copies are split between pages, and their ends were not found",
            done.unresolved
        );
        ensure!(
            after.seen.is_empty(),
            "{} copies are left in its memory",
            after.seen.total()
        );
        Ok(done)
    }

    /// Whether the machine works with the new key, by the operator's own check.
    pub async fn check(&self, machine: &MachineHandle) -> Result<()> {
        if let Some(command) = &self.check {
            // A program may need a moment after it was held still.
            let mut last = Ok(String::new());
            for _ in 0..10 {
                last = run(machine, command, SHORT).await;
                if last.is_ok() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            last.context("the check failed")?;
        }
        Ok(())
    }

    /// Repairs a machine that runs or is paused. The files come first: reading
    /// them leaves the old key in the machine's memory.
    ///
    /// The operator's check is for those that had the key: the others need not
    /// be able to do what it asks.
    pub async fn repair(&self, machine: &Machine, had: bool) -> Result<Repaired> {
        let files = self.files(machine).await?;
        let memory = self.rewrite(machine).await?.changed.total();
        // In a machine with a system of its own no command can be run.
        let had = had || files.as_ref().is_some_and(Fixed::is_any);
        let checked = self.check.is_some()
            && had
            && machine.phase == Phase::Running
            && machine.shape.kind == Kind::Oci;
        if checked {
            self.check(&self.client.machine(machine)).await?;
        }
        Ok(Repaired {
            memory,
            files,
            checked,
        })
    }
}
