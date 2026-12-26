//! Has the key replaced in a machine's files, by the guest service. A machine
//! that does not have it is given it for as long as that takes.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use retcon_core::wire::{FIX, Files, Fixed, GUEST, pack, unpack};
use tokio_stream::StreamExt;
use virtax::{Kind, Machine, MachineHandle, Phase, UsesService};

use crate::rotate::Rotation;

/// For the service to be fetched and started.
const START: Duration = Duration::from_secs(60);

impl Rotation {
    /// None where nothing of Retcon's can run: in a machine that is paused, in
    /// one with a system of its own, or on a cluster without the service.
    pub async fn files(&self, machine: &Machine) -> Result<Option<Fixed>> {
        if !self.has_guest || machine.phase != Phase::Running || machine.shape.kind != Kind::Oci {
            return Ok(None);
        }
        let handle = self.client.machine(machine);
        let inside = machine.inside.as_ref();
        let had =
            inside.is_some_and(|inside| inside.services.iter().any(|uses| uses.service == GUEST));
        if !had {
            handle
                .add_service(UsesService::new(GUEST))
                .await
                .context("giving it the guest service")?;
        }
        let fixed = self.fix(&handle).await;
        if !had {
            handle
                .remove_service(GUEST)
                .await
                .context("taking the guest service away")?;
        }
        let fixed = fixed.context("replacing the key in its files")?;
        for (file, why) in &fixed.left {
            self.problem(format!(
                "{file} in machine {} has the old key: {why}",
                machine.id
            ));
        }
        Ok(Some(fixed))
    }

    async fn fix(&self, handle: &MachineHandle) -> Result<Fixed> {
        let files = Files {
            old: self.old.clone(),
            new: self.new.clone(),
        };
        let asked = pack(&serde_json::to_vec(&files)?);
        let end = tokio::time::Instant::now() + START;
        loop {
            let error = match self.call(handle, asked.clone()).await {
                Ok(fixed) => return Ok(fixed),
                Err(error) => error,
            };
            if tokio::time::Instant::now() > end {
                return Err(error);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn call(&self, handle: &MachineHandle, asked: Vec<u8>) -> Result<Fixed> {
        let mut answers = handle.call(GUEST, FIX, tokio_stream::once(asked)).await?;
        let answer = answers
            .next()
            .await
            .ok_or_else(|| anyhow!("the guest service did not answer"))??;
        let json =
            unpack(&answer).ok_or_else(|| anyhow!("the guest service's answer cannot be read"))?;
        Ok(serde_json::from_slice(json)?)
    }
}
