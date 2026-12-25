//! The secret store: where machines that start from now on get the key.

use anyhow::{Context, Result, bail};
use retcon_core::Secret;
use virtax::{Client, SecretRef, StoreId};

/// The secret of this name: `STORE/NAME`, or a name that one store has.
pub async fn resolve(client: &Client, text: &str) -> Result<SecretRef> {
    if let Some((store, name)) = text.split_once('/') {
        let store: StoreId = store
            .parse()
            .ok()
            .with_context(|| format!("{store} is not a store's id"))?;
        return Ok(SecretRef::new(store, name));
    }
    let stores = client.secrets().list_stores().await?;
    let having: Vec<_> = stores
        .iter()
        .filter(|store| store.secrets.iter().any(|name| name == text))
        .collect();
    match having[..] {
        [store] => Ok(SecretRef::new(&store.id, text)),
        [] => bail!("no secret store has {text}"),
        _ => {
            let ids: Vec<_> = having
                .iter()
                .map(|store| format!("{}/{text}", store.id))
                .collect();
            bail!(
                "more than one store has {text}: name one of {}",
                ids.join(", ")
            )
        }
    }
}

/// Sets the new key first: a machine that starts, or a copy made for a repair,
/// is given its secrets again, and must be given the new one.
pub async fn set(client: &Client, secret: &SecretRef, key: &Secret) -> Result<()> {
    // Ask for it first: `set` would make a secret of a name mistyped.
    client
        .secrets()
        .get(secret)
        .await
        .with_context(|| format!("secret {secret}"))?;
    client
        .store(&secret.store)
        .set(&secret.name, key.bytes())
        .await?;
    Ok(())
}
