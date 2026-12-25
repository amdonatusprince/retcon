//! Takes the old key out of everything, and puts the new one in its place.

use std::path::PathBuf;

use anyhow::{Result, ensure};
use retcon_core::Secret;
use retcon_core::wire::{Ask, Hello};
use virtax::Client;

use crate::scan::ask;
use crate::store;

pub struct Rotation {
    pub client: Client,
    pub agent: PathBuf,
    pub old: Secret,
    pub new: Secret,
}

impl Rotation {
    pub fn new(client: Client, agent: PathBuf, old: Secret, new: Secret) -> Result<Self> {
        ensure!(old != new, "the old key and the new one are the same");
        let (was, is) = (old.bytes().len(), new.bytes().len());
        ensure!(
            was == is,
            "the old key has {was} bytes and the new one {is}: they must be as long"
        );
        Ok(Self {
            client,
            agent,
            old,
            new,
        })
    }

    pub async fn run(&self, secret: &str) -> Result<()> {
        // Before anything changes: can the rest be done at all?
        let hello: Hello = ask(&self.agent, &Ask::Hello)?;
        ensure!(
            hello.lacks.is_empty(),
            "the agent lacks {}",
            hello.lacks.join(", ")
        );
        let secret = store::resolve(&self.client, secret).await?;
        println!(
            "rotating {} to {}",
            self.old.fingerprint(),
            self.new.fingerprint()
        );
        store::set(&self.client, &secret, &self.new).await?;
        println!("  {secret} holds the new key");
        Ok(())
    }
}
