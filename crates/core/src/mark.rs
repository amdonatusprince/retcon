//! Tells a revoked key again without keeping it. For each form of the key there
//! is its length, a hash that can be rolled over bytes one at a time, and a
//! SHA-256 that decides. Neither gives back a key that was made at random.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::find::{Form, Found, patterns};
use crate::secret::{Secret, hex};

/// Odd, so that every byte counts however long the form is.
const BASE: u64 = 0x9E37_79B9_7F4A_7C15;

/// A key that must not be anywhere any more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    /// The start of the key's hash, as in reports.
    pub key: String,
    forms: Vec<Marked>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Marked {
    form: Form,
    len: usize,
    rolling: u64,
    sha256: String,
}

fn rolling(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |hash: u64, byte| {
        hash.wrapping_mul(BASE).wrapping_add(u64::from(*byte) + 1)
    })
}

impl Mark {
    pub fn new(key: &Secret) -> Self {
        let forms = patterns(key.bytes())
            .into_iter()
            .map(|pattern| Marked {
                form: pattern.form,
                len: pattern.needle.len(),
                rolling: rolling(&pattern.needle),
                sha256: hex(&Sha256::digest(&pattern.needle)),
            })
            .collect();
        Self {
            key: key.fingerprint(),
            forms,
        }
    }

    pub fn longest(&self) -> usize {
        self.forms.iter().map(|form| form.len).max().unwrap_or(0)
    }

    /// Counts the copies in `data` that end after `from`.
    pub fn count(&self, data: &[u8], from: usize) -> Found {
        let mut found = Found::default();
        for form in &self.forms {
            // What ends at `from` or before was counted with what came before.
            let start = (from + 1).saturating_sub(form.len);
            for at in form.places(&data[start..]) {
                if hex(&Sha256::digest(&data[start + at..start + at + form.len])) == form.sha256 {
                    found.add(form.form, 1);
                }
            }
        }
        found
    }
}

impl Marked {
    /// Where the rolling hash is the form's.
    fn places(&self, data: &[u8]) -> Vec<usize> {
        let mut places = Vec::new();
        let Some(rest) = data.get(self.len..) else {
            return places;
        };
        let top = (1..self.len).fold(1u64, |power, _| power.wrapping_mul(BASE));
        let mut hash = rolling(&data[..self.len]);
        if hash == self.rolling {
            places.push(0);
        }
        for (at, (out, into)) in data.iter().zip(rest).enumerate() {
            hash = hash.wrapping_sub((u64::from(*out) + 1).wrapping_mul(top));
            hash = hash.wrapping_mul(BASE).wrapping_add(u64::from(*into) + 1);
            if hash == self.rolling {
                places.push(at + 1);
            }
        }
        places
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "sk_live_0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    #[test]
    fn a_mark_finds_the_key_it_does_not_have() {
        let key = Secret::new(KEY).unwrap();
        let mark = Mark::new(&key);
        let text = serde_json::to_string(&mark).unwrap();
        assert!(!text.contains(KEY) && !text.contains(&hex(KEY.as_bytes())));
        let mut data = vec![0u8; 10_000];
        data[0..40].copy_from_slice(KEY.as_bytes());
        data[5000..5080].copy_from_slice(hex(KEY.as_bytes()).as_bytes());
        data[9960..].copy_from_slice(KEY.as_bytes());
        let found = mark.count(&data, 0);
        assert_eq!((found.0[&Form::Plain], found.0[&Form::Hex]), (2, 1));
        assert!(mark.count(&vec![7; 9000], 0).is_empty());
        assert!(mark.count(b"short", 0).is_empty());
    }

    #[test]
    fn pieces_give_the_same_as_the_whole() {
        let mark = Mark::new(&Secret::new(KEY).unwrap());
        let mut data = vec![1u8; 3000];
        for at in [990, 1000, 1961, 2500] {
            data[at..at + 40].copy_from_slice(KEY.as_bytes());
        }
        let (whole, mut found) = (mark.count(&data, 0), Found::default());
        let mut window: Vec<u8> = Vec::new();
        for piece in data.chunks(1000) {
            let from = window.len();
            window.extend_from_slice(piece);
            found.all(&mark.count(&window, from));
            window.drain(..window.len().saturating_sub(mark.longest()));
        }
        assert_eq!(found, whole);
    }
}
