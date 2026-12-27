//! Watches for new points that contain a revoked key: one that was rotated out
//! can come back, with a copy of an old disk or a program that kept it.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::PoisonError;
use std::time::Duration;

use anyhow::Result;
use retcon_core::wire::{Ask, Revoked};
use virtax::{Client, Point};

use crate::metrics::{Shared, now};
use crate::point::LABEL;
use crate::scan::ask;

/// On a point that contains a revoked key: which, by the start of its hash.
pub const REVOKED: &str = "retcon-revoked";

/// Looks once, and labels the points that are not in `known` and have a key.
/// A point has the layers its machine had, so it is enough to look at those.
async fn look(
    client: &Client,
    agent: &Path,
    known: &mut BTreeSet<String>,
) -> Result<Vec<(Point, String)>> {
    let points = client.points().list().await?;
    let new: Vec<&Point> = points
        .iter()
        .filter(|point| !known.contains(point.id.as_str()) && !point.labels.contains_key(LABEL))
        .collect();
    let mut flagged = Vec::new();
    if !new.is_empty() {
        // Asked after the points: the layers of all of them are there by now.
        let revoked: Revoked = ask(agent, &Ask::Guard)?;
        for point in new {
            if let Some(keys) = revoked.machines.get(point.of.as_str()) {
                let keys: Vec<&str> = keys.keys().map(String::as_str).collect();
                let labels = point
                    .labels
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str()));
                let labels = labels.filter(|(key, _)| *key != REVOKED);
                let keys = keys.join(".");
                client
                    .point(&point.id)
                    .update()
                    .labels(labels)
                    .label(REVOKED, &keys)
                    .await?;
                flagged.push((point.clone(), keys));
            }
        }
    }
    *known = points.iter().map(|point| point.id.to_string()).collect();
    Ok(flagged)
}

/// Watches until it is stopped, or looks once. True if a point was flagged.
pub async fn guard(
    client: &Client,
    agent: &Path,
    every: Duration,
    once: bool,
    watched: &Shared,
) -> Result<bool> {
    let mut known = BTreeSet::new();
    let revoked: Revoked = ask(agent, &Ask::Guard)?;
    println!("watching for {} revoked keys", revoked.keys.len());
    let count = || watched.lock().unwrap_or_else(PoisonError::into_inner);
    count().keys = revoked.keys.len();
    loop {
        let flagged = match look(client, agent, &mut known).await {
            Ok(flagged) => {
                count().looked = now();
                flagged
            }
            // It goes on through a restart of Virtax or of the agent.
            Err(error) if !once => {
                eprintln!("could not look: {error:#}");
                count().failed += 1;
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        count().flagged += flagged.len() as u64;
        for (point, keys) in &flagged {
            println!(
                "point {} \"{}\" of machine {} contains the revoked key {keys}",
                point.id, point.name, point.of
            );
        }
        if once {
            return Ok(!flagged.is_empty());
        }
        tokio::time::sleep(every).await;
    }
}
