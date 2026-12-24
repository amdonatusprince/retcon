//! Virtax runs on Linux only. This lets the rest be built and tested elsewhere.

use anyhow::{Result, bail};
use retcon_core::Secret;
use retcon_core::find::Rewritten;

pub fn rewrite(machine: &str, _: &Secret, _: &Secret) -> Result<Rewritten> {
    let taps = crate::held::machine(machine)?.taps.len();
    bail!("machine {machine} with {taps} network devices can be rewritten on Linux only")
}
