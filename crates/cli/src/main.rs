//! Retcon: takes a leaked key out of Virtax machines that already exist.

mod map;

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use retcon_core::wire::{self, Ask, Hello};
use virtax::Client;

use crate::map::Map;

#[derive(Parser)]
#[command(
    name = "retcon",
    version,
    about = "Snapshots remember leaked keys. Retcon makes them forget."
)]
struct Args {
    /// The agent's socket on this worker.
    #[arg(long, global = true, env = "RETCON_AGENT", default_value = wire::SOCKET)]
    agent: PathBuf,
    #[command(subcommand)]
    what: What,
}

#[derive(Subcommand)]
enum What {
    /// Check that the cluster and the agent answer and have what Retcon needs.
    Doctor,
    /// Show which machines and points come from which.
    Map,
}

async fn cluster() -> anyhow::Result<Client> {
    // Reads VIRTAX_API and VIRTAX_API_KEY, as vx does.
    Client::from_env().await.context("connecting to Virtax")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.what {
        What::Doctor => {
            let map = Map::read(&cluster().await?)
                .await
                .context("asking Virtax")?;
            println!(
                "Virtax: {} machines, {} points",
                map.machines.len(),
                map.points.len()
            );
            let hello: Hello = wire::ask(&args.agent, &Ask::Hello).map_err(anyhow::Error::msg)?;
            println!("agent: {} on {}", hello.version, hello.host);
            anyhow::ensure!(
                hello.lacks.is_empty(),
                "the agent lacks {}",
                hello.lacks.join(", ")
            );
        }
        What::Map => print!("{}", Map::read(&cluster().await?).await?.tree()),
    }
    Ok(())
}
