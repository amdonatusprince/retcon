//! Retcon: takes a leaked key out of Virtax machines that already exist.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use retcon_core::wire::{self, Ask, Hello};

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
    /// Check that the agent answers and has what it needs.
    Doctor,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.what {
        What::Doctor => {
            let hello: Hello = wire::ask(&args.agent, &Ask::Hello).map_err(anyhow::Error::msg)?;
            println!("agent {} on {}", hello.version, hello.host);
            anyhow::ensure!(
                hello.lacks.is_empty(),
                "the agent lacks {}",
                hello.lacks.join(", ")
            );
            println!("it has all it needs");
            Ok(())
        }
    }
}
