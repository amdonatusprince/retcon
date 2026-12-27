//! Retcon's agent: runs as root on a Virtax worker, and reads and rewrites
//! what only root can: the memory of machines and the pool.

mod ends;
mod guard;
mod held;
mod memory;
mod pool;
mod serve;
#[cfg_attr(not(target_os = "linux"), path = "vmm_elsewhere.rs")]
mod vmm;

use std::path::PathBuf;

use clap::Parser;
use retcon_core::wire;

#[derive(Parser)]
#[command(name = "retcon-agent", version, about)]
struct Args {
    /// Where to listen. Only root can open the socket.
    #[arg(long, default_value = wire::SOCKET)]
    socket: PathBuf,
    /// The file that is the cluster's pool.
    #[arg(long, default_value = pool::FILE)]
    pool: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    // Safety: it takes nothing and cannot fail.
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "the agent must run as root"
    );
    serve::serve(&args.socket, &args.pool)
}
