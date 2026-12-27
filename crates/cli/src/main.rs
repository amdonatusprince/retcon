//! Retcon: takes a leaked key out of Virtax machines that already exist.

mod files;
mod guard;
mod journal;
mod keys;
mod knock;
mod layers;
mod machine;
mod map;
mod metrics;
mod point;
mod report;
mod rotate;
mod scan;
mod sleeping;
mod store;
mod wipe;

use std::net::SocketAddr;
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
    /// Show where a key is, and change nothing. Exits with 2 if it is anywhere.
    Scan {
        /// A file that holds the key, or `-` for standard input.
        #[arg(long)]
        key: PathBuf,
        /// Print the findings as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Replace a leaked key everywhere this worker has it.
    Rotate {
        /// The secret that leaked: its name, or STORE/NAME.
        secret: String,
        /// A file that holds the leaked key.
        #[arg(long)]
        old: PathBuf,
        /// A file that holds the key to use from now on.
        #[arg(long)]
        new: PathBuf,
        /// Go on even if the old key is found nowhere here.
        #[arg(long)]
        unseen: bool,
        /// A command run in each machine after its repair, by `sh -c`. It must
        /// succeed only if the machine works with the new key.
        #[arg(long)]
        check: Option<String>,
        /// A command run here for each machine that sleeps, once it is repaired:
        /// a request to the host that wakes it, by its name in $HOST. The
        /// ingress node's address is in $ADDRESS. It must succeed.
        #[arg(long)]
        knock: Option<String>,
        /// Where to note how machines were, to put them back if this is
        /// interrupted. Run the same command again to go on.
        #[arg(long, default_value = "/var/lib/retcon/journal.json")]
        journal: PathBuf,
        /// Write what was done, and the scan after it, to this file as JSON.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Watch for new points that contain a revoked key, and label them. Every
    /// key that was rotated out is one.
    Guard {
        /// How often to look, in seconds.
        #[arg(long, default_value_t = 5)]
        every: u64,
        /// Look at the points there are, and exit with 2 if one has a key.
        #[arg(long)]
        once: bool,
        /// Serve metrics for Prometheus at this address, such as
        /// 127.0.0.1:9469.
        #[arg(long)]
        metrics: Option<SocketAddr>,
    },
    /// Have the witness accept this key, and no other.
    Accept {
        /// A file that holds the key, or `-` for standard input.
        #[arg(long)]
        key: PathBuf,
    },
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
        What::Scan { key, json } => {
            let (key, client) = (keys::read(&key)?, cluster().await?);
            let findings = scan::scan(&client, &args.agent, &key).await?;
            match json {
                true => println!("{}", serde_json::to_string_pretty(&findings)?),
                false => print!("{findings}"),
            }
            if !findings.is_clean() {
                std::process::exit(2);
            }
        }
        What::Rotate {
            secret,
            old,
            new,
            unseen,
            check,
            knock,
            journal,
            report,
        } => {
            let (old, new) = (keys::read(&old)?, keys::read(&new)?);
            let journal = journal::Journal::open(&journal)?;
            let client = cluster().await?;
            let mut rotation = rotate::Rotation::new(client, args.agent, old, new, check, journal)?;
            rotation.knock = knock;
            rotation.unseen = unseen;
            let done = tokio::select! {
                done = rotation.run(&secret) => done,
                _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("interrupted")),
            };
            if let Err(error) = done {
                if !rotation.begun {
                    return Err(error);
                }
                println!("{error:#}: putting everything back");
                rotation.recover().await?;
                return Err(
                    error.context("the rotation is not done: run the same command again to go on")
                );
            }
            let said = rotation.report();
            if let Err(error) = std::fs::write(report::LAST, serde_json::to_vec_pretty(&*said)?) {
                eprintln!("the metrics will not tell of this rotation: {error}");
            }
            if let Some(path) = report {
                std::fs::write(&path, serde_json::to_vec_pretty(&*said)?)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            print!("{said}");
            if !said.is_done() {
                std::process::exit(2);
            }
        }
        What::Guard {
            every,
            once,
            metrics,
        } => {
            let every = std::time::Duration::from_secs(every.max(1));
            let watched = metrics::Shared::default();
            if let Some(at) = metrics {
                metrics::serve(at, watched.clone(), report::LAST.into())?;
            }
            if guard::guard(&cluster().await?, &args.agent, every, once, &watched).await? {
                std::process::exit(2);
            }
        }
        What::Accept { key } => {
            let sha256 = keys::read(&key)?.sha256();
            scan::ask::<()>(&args.agent, &Ask::Accept { sha256 })?;
        }
        What::Map => {
            let mut map = Map::read(&cluster().await?).await?;
            // Without the agent, or for a machine that is elsewhere, there is
            // less to tell.
            map.by_layers(|id| {
                let machine = id.to_owned();
                scan::ask(&args.agent, &Ask::Layers { machine }).unwrap_or_default()
            });
            print!("{}", map.tree());
        }
    }
    Ok(())
}
