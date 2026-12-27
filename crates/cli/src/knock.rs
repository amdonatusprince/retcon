//! Proves a repaired machine from the outside: a real request to its host in
//! Virtax's ingress wakes it, and it must answer with the new key.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use virtax::{Host, HostDns, Machine, Phase};

use crate::rotate::Rotation;

/// As long as the ingress node holds a connection for a machine to wake.
const HELD: Duration = Duration::from_secs(120);

impl Rotation {
    /// Has the operator's command make a request to a sleeping machine, and
    /// puts the machine back to sleep. None if no host of its wakes it.
    pub async fn knock(&self, machine: &Machine, command: &str) -> Result<Option<Duration>> {
        let hosts = self.client.hosts().list().machine(&machine.id).await?;
        let Some(host) = hosts.iter().find(|host| host.wakes) else {
            return Ok(None);
        };
        let handle = self.client.machine(machine);
        ensure!(
            handle.get().await?.phase == Phase::Hibernated,
            "it did not sleep"
        );
        self.journal.remember(machine)?;
        let began = Instant::now();
        let asked = request(host, command).await;
        let took = began.elapsed();
        let phase = handle.get().await?.phase;
        self.back_to_sleep(machine).await?;
        asked?;
        ensure!(phase == Phase::Running, "the request did not wake it");
        Ok(Some(took))
    }
}

async fn request(host: &Host, command: &str) -> Result<()> {
    let address = match &host.dns {
        Some(HostDns::Owner { addresses }) => addresses.first().cloned().unwrap_or_default(),
        _ => String::new(),
    };
    let run = tokio::process::Command::new("sh")
        .args(["-c", command])
        .env("HOST", &host.hostname)
        .env("ADDRESS", address)
        .kill_on_drop(true)
        .output();
    let done = tokio::time::timeout(HELD, run)
        .await
        .context("the request took too long")??;
    ensure!(
        done.status.success(),
        "the request to {} failed: {}{}",
        host.hostname,
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr).trim()
    );
    Ok(())
}
