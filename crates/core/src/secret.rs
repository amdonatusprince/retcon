use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Shorter keys would be found by chance in gigabytes of memory.
pub const SHORTEST: usize = 16;
/// In hexadecimal, no longer than half of a page.
pub const LONGEST: usize = 1024;

/// A key. It is never printed, and its bytes are cleared when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, String> {
        let bytes = Zeroizing::new(bytes.into());
        if bytes.len() > LONGEST {
            return Err(format!(
                "the key has {} bytes, and Retcon takes at most {LONGEST}",
                bytes.len()
            ));
        }
        if bytes.len() < SHORTEST {
            return Err(format!(
                "the key has {} bytes, and Retcon needs at least {SHORTEST} to find it safely",
                bytes.len()
            ));
        }
        Ok(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn sha256(&self) -> String {
        hex(&Sha256::digest(self.bytes()))
    }

    /// Enough of the hash to tell keys apart in a report.
    pub fn fingerprint(&self) -> String {
        self.sha256()[..12].to_owned()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({})", self.fingerprint())
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&Zeroizing::new(hex(self.bytes())))
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(from)?);
        let bytes = unhex(&text).ok_or_else(|| D::Error::custom("a key is not hexadecimal"))?;
        Self::new(bytes).map_err(D::Error::custom)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, odd) = text.as_bytes().as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_never_printed() {
        let key = Secret::new("sk_live_0123456789abcdef").unwrap();
        assert!(!format!("{key:?}").contains("0123456789"));
    }

    #[test]
    fn a_key_goes_over_the_wire_and_back() {
        let key = Secret::new(vec![0, 255, 7, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]).unwrap();
        let text = serde_json::to_string(&key).unwrap();
        assert_eq!(serde_json::from_str::<Secret>(&text).unwrap(), key);
    }

    #[test]
    fn a_short_key_is_refused() {
        assert!(Secret::new("hunter2").is_err());
        assert!(serde_json::from_str::<Secret>("\"00\"").is_err());
    }
}
