//! What Retcon's programs share: secrets, how a key is found and replaced in
//! bytes, and what the controller and the agents say to each other.

pub mod find;
pub mod mark;
pub mod secret;
pub mod wire;

pub use find::{Finder, Form, Found};
pub use secret::Secret;
pub use zeroize::Zeroizing;
