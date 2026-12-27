//! Looks for revoked keys in what machines save. A layer under a machine's
//! memory never changes, so each is looked at once.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result};
use retcon_core::mark::Mark;
use retcon_core::wire::{ByName, Revoked};
use retcon_core::{Found, Secret};

use crate::held;
use crate::memory::Module;

/// Hashes of the revoked keys, and no key.
const FILE: &str = "/var/lib/retcon/revoked.json";

/// What was found in each layer, by key.
static SEEN: Mutex<BTreeMap<String, ByName<Found>>> = Mutex::new(BTreeMap::new());

fn marks() -> Result<Vec<Mark>> {
    match std::fs::read(FILE) {
        Ok(text) => serde_json::from_slice(&text).with_context(|| format!("reading {FILE}")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| format!("reading {FILE}")),
    }
}

pub fn revoke(key: &Secret) -> Result<()> {
    let mut seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner);
    let (mark, mut marks) = (Mark::new(key), marks()?);
    if !marks.contains(&mark) {
        marks.push(mark);
        if let Some(directory) = Path::new(FILE).parent() {
            std::fs::create_dir_all(directory)?;
        }
        let new = format!("{FILE}.new");
        std::fs::write(&new, serde_json::to_vec_pretty(&marks)?)?;
        std::fs::rename(&new, FILE).with_context(|| format!("writing {FILE}"))?;
        seen.clear();
    }
    Ok(())
}

pub fn look() -> Result<Revoked> {
    let (marks, machines) = (marks()?, held::machines()?);
    let mut revoked = Revoked {
        keys: marks.iter().map(|mark| mark.key.clone()).collect(),
        machines: ByName::new(),
    };
    if marks.is_empty() {
        return Ok(revoked);
    }
    let module = Module::open()?;
    // Held all along: two that ask at once would do the same work.
    let mut seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner);
    let regions = || machines.values().flat_map(|machine| &machine.regions);
    seen.retain(|layer, _| regions().any(|region| region.under.contains(layer)));
    for region in regions() {
        for layer in &region.under {
            if !seen.contains_key(layer) {
                let found = module.count_marks(layer, region.size, &marks);
                // Virtax may have merged it away meanwhile.
                if let Ok(found) = found {
                    seen.insert(layer.clone(), found);
                }
            }
        }
    }
    for (id, machine) in &machines {
        for layer in machine.regions.iter().flat_map(|region| &region.under) {
            for (key, found) in seen.get(layer).into_iter().flatten() {
                revoked
                    .machines
                    .entry(id.clone())
                    .or_default()
                    .entry(key.clone())
                    .or_default()
                    .all(found);
            }
        }
    }
    Ok(revoked)
}
