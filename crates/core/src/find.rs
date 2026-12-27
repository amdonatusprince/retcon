//! Finds a key in bytes, and puts another in its place.
//!
//! A program keeps a key in more than one shape. It is looked for as it is, in
//! hexadecimal, and in base64 at each of the three places a group of three
//! bytes can begin. Memory is also a set of pages that need not lie next to
//! each other, so a key can begin at the end of one and go on in another.

use std::collections::BTreeMap;

use memchr::memmem;
use serde::{Deserialize, Serialize};

use crate::Secret;

pub const PAGE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Form {
    Plain,
    Hex,
    Base64,
    /// Most of the key at the edge of a page, the rest in another.
    Split,
}

/// How many copies there are, by form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found(pub BTreeMap<Form, u64>);

impl Found {
    pub fn add(&mut self, form: Form, copies: u64) {
        if copies > 0 {
            *self.0.entry(form).or_default() += copies;
        }
    }

    pub fn all(&mut self, other: &Self) {
        for (form, copies) in &other.0 {
            self.add(*form, *copies);
        }
    }

    pub fn total(&self) -> u64 {
        self.0.values().sum()
    }

    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }
}

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// One shape of the key. In base64 the first and the last character can hold
/// bits of the key and of its neighbours: `needle` leaves them out, and
/// `before` and `after` say which of their bits are the key's.
pub(crate) struct Pattern {
    pub form: Form,
    pub needle: Vec<u8>,
    before: Option<Shared>,
    after: Option<Shared>,
    alphabet: &'static [u8; 64],
}

#[derive(Clone, Copy)]
struct Shared {
    mask: u8,
    bits: u8,
}

pub(crate) fn patterns(key: &[u8]) -> Vec<Pattern> {
    let plain = |form, needle| Pattern {
        form,
        needle,
        before: None,
        after: None,
        alphabet: STANDARD,
    };
    let lower = crate::secret::hex(key).into_bytes();
    let mut all = vec![
        plain(Form::Plain, key.to_vec()),
        plain(Form::Hex, lower.clone()),
        plain(Form::Hex, lower.to_ascii_uppercase()),
    ];
    for alphabet in [STANDARD, URL_SAFE] {
        all.extend((0..3).map(|skipped| base64(key, skipped, alphabet)));
    }
    all
}

/// The key in base64 where it begins `skipped` bytes into a group of three.
fn base64(key: &[u8], skipped: usize, alphabet: &'static [u8; 64]) -> Pattern {
    let bit = |at: usize| {
        let byte = (at / 8).checked_sub(skipped).and_then(|at| key.get(at));
        byte.map_or(0, |byte| byte >> (7 - at % 8) & 1)
    };
    let sextet = |index: usize| (0..6).fold(0, |value, at| value << 1 | bit(index * 6 + at));
    let (from, to) = (skipped * 8, (skipped + key.len()) * 8);
    let needle = (from.div_ceil(6)..to / 6)
        .map(|index| alphabet[usize::from(sextet(index))])
        .collect();
    let before = (from % 6 != 0).then(|| Shared {
        mask: 0x3f >> (from % 6),
        bits: sextet(from / 6),
    });
    let after = (to % 6 != 0).then(|| Shared {
        mask: 0x3f << (6 - to % 6) & 0x3f,
        bits: sextet(to / 6),
    });
    Pattern {
        form: Form::Base64,
        needle,
        before,
        after,
        alphabet,
    }
}

impl Shared {
    fn put(self, into: &mut u8, alphabet: &[u8; 64]) {
        let value = match *into {
            b'-' => Some(62),
            b'_' => Some(63),
            other => STANDARD.iter().position(|each| *each == other),
        };
        if let Some(value) = value {
            *into = alphabet[value & usize::from(!self.mask) | usize::from(self.bits)];
        }
    }
}

/// A place where a copy was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub at: usize,
    pub form: Form,
    pattern: usize,
}

/// At least half of the key at the edge of a page: its first `len` bytes at
/// the end of one, or its last `len` at the start of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub at: usize,
    pub len: usize,
    pub first: bool,
}

/// What a rewrite did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rewritten {
    pub changed: Found,
    /// Split copies whose other part could not be told from chance. They are
    /// left as they are, and a scan finds them again.
    pub unresolved: u64,
}

pub struct Finder {
    key: Secret,
    patterns: Vec<Pattern>,
}

impl Finder {
    pub fn new(key: &Secret) -> Self {
        let mut patterns = patterns(key.bytes());
        // The two alphabets differ in two characters only.
        let mut seen = std::collections::HashSet::new();
        patterns.retain(|pattern| seen.insert(pattern.needle.clone()));
        Self {
            key: key.clone(),
            patterns,
        }
    }

    /// Every whole copy in `data`.
    pub fn hits(&self, data: &[u8]) -> Vec<Hit> {
        let mut hits = Vec::new();
        for (pattern, each) in self.patterns.iter().enumerate() {
            hits.extend(memmem::find_iter(data, &each.needle).map(|at| Hit {
                at,
                form: each.form,
                pattern,
            }));
        }
        hits.sort_by_key(|hit| hit.at);
        hits
    }

    /// Every longer part of a split copy in `data`, which begins on a page.
    pub fn parts(&self, data: &[u8]) -> Vec<Part> {
        let (key, n) = (self.key.bytes(), self.key.bytes().len());
        // Of a key cut in the middle, only the first part counts.
        let (first, last) = (n.div_ceil(2), n / 2 + 1);
        let mut parts = Vec::new();
        for at in memmem::find_iter(data, &key[..first]) {
            let len = PAGE - at % PAGE;
            let cut = at + len;
            if (first..n).contains(&len)
                && data.get(at..cut) == Some(&key[..len])
                && data.get(cut..at + n) != Some(&key[len..])
            {
                parts.push(Part {
                    at,
                    len,
                    first: true,
                });
            }
        }
        for found in memmem::find_iter(data, &key[n - last..]) {
            let end = found + last;
            let len = end % PAGE;
            let at = end - len;
            if (last..n).contains(&len)
                && data[at..end] == key[n - len..]
                && (at < n - len || data[at - (n - len)..at] != key[..n - len])
            {
                parts.push(Part {
                    at,
                    len,
                    first: false,
                });
            }
        }
        parts
    }

    /// Counts the copies in `data`, which begins on a page.
    pub fn count(&self, data: &[u8]) -> Found {
        let mut found = Found::default();
        for hit in self.hits(data) {
            found.add(hit.form, 1);
        }
        found.add(Form::Split, self.parts(data).len() as u64);
        found
    }

    /// Puts `new` in place of every copy in `data`, a machine's whole memory.
    pub fn rewrite(&self, data: &mut [u8], new: &Secret) -> Result<Rewritten, String> {
        same_length(self.key.bytes(), new.bytes())?;
        let (old, secret, new) = (self.key.bytes(), new, new.bytes());
        let mut done = Rewritten::default();
        let mut cuts: BTreeMap<(bool, usize), Vec<usize>> = BTreeMap::new();
        for part in self.parts(data) {
            cuts.entry((part.first, part.len))
                .or_default()
                .push(part.at);
        }
        for ((first, len), places) in cuts {
            let (here, rest) = if first {
                (0..len, len..old.len())
            } else {
                (old.len() - len..old.len(), 0..old.len() - len)
            };
            // Keys often begin alike (`sk_live_`): then there is nothing to change.
            if old[rest.clone()] != new[rest.clone()] {
                let others = self.other_parts(data, rest.clone(), first);
                if others.is_empty() || rest.len() < 8 && others.len() != places.len() {
                    done.unresolved += places.len() as u64;
                    continue;
                }
                for at in others {
                    data[at..at + rest.len()].copy_from_slice(&new[rest.clone()]);
                }
            }
            for at in &places {
                data[*at..at + len].copy_from_slice(&new[here.clone()]);
            }
            done.changed.add(Form::Split, places.len() as u64);
        }
        done.changed.all(&self.replace(data, secret)?);
        Ok(done)
    }

    /// Puts `new` in place of every whole copy in `data`.
    pub fn replace(&self, data: &mut [u8], new: &Secret) -> Result<Found, String> {
        let (old, new) = (self.key.bytes(), new.bytes());
        same_length(old, new)?;
        let mut done = Found::default();
        let replacing: Vec<_> = self
            .patterns
            .iter()
            .map(|pattern| {
                patterns(new)
                    .into_iter()
                    .zip(patterns(old))
                    .find(|(_, was)| was.needle == pattern.needle)
                    .map(|(to, _)| to)
            })
            .collect();
        for hit in self.hits(data) {
            let Some(to) = &replacing[hit.pattern] else {
                return Err("a form of the key has no counterpart".into());
            };
            let end = hit.at + to.needle.len();
            data[hit.at..end].copy_from_slice(&to.needle);
            if let (Some(shared), true) = (to.before, hit.at > 0) {
                shared.put(&mut data[hit.at - 1], to.alphabet);
            }
            if let (Some(shared), Some(byte)) = (to.after, data.get_mut(end)) {
                shared.put(byte, to.alphabet);
            }
            done.add(hit.form, 1);
        }
        Ok(done)
    }

    /// The pages that have bytes `rest` of the key at their edge. Fewer than
    /// four bytes would be there by chance.
    fn other_parts(&self, data: &[u8], rest: std::ops::Range<usize>, at_start: bool) -> Vec<usize> {
        let bytes = &self.key.bytes()[rest];
        if bytes.len() < 4 {
            return Vec::new();
        }
        (0..data.len() / PAGE)
            .map(|page| page * PAGE + if at_start { 0 } else { PAGE - bytes.len() })
            .filter(|at| &data[*at..*at + bytes.len()] == bytes)
            .collect()
    }
}

fn same_length(old: &[u8], new: &[u8]) -> Result<(), String> {
    match old.len() == new.len() {
        true => Ok(()),
        false => Err(format!(
            "the old key has {} bytes and the new one {}: they must be as long",
            old.len(),
            new.len()
        )),
    }
}

/// Counts copies in bytes that come in pieces, so that a machine's memory or a
/// pool is never held whole. Pieces are whole pages, but for the last.
pub struct Stream<'a> {
    finder: &'a Finder,
    /// The last page of what came before, and the piece after it.
    window: Vec<u8>,
    kept: usize,
    base: u64,
}

impl Finder {
    /// `at` is where the first piece is: a whole number of pages.
    pub fn stream(&self, at: u64) -> Stream<'_> {
        Stream {
            finder: self,
            window: Vec::new(),
            kept: 0,
            base: at,
        }
    }
}

impl Stream<'_> {
    /// Looks at the next piece, and says where each copy begins.
    pub fn feed(&mut self, piece: &[u8], mut found: impl FnMut(u64, Form)) {
        self.window.extend_from_slice(piece);
        let (kept, len) = (self.kept, self.window.len());
        for hit in self.finder.hits(&self.window) {
            if hit.at + self.finder.patterns[hit.pattern].needle.len() > kept {
                found(self.base + hit.at as u64, hit.form);
            }
        }
        for part in self.finder.parts(&self.window) {
            // One that ends the window may go on in the next piece: it is
            // looked at again then, or by `end`.
            let due = if part.first {
                part.at + part.len < len
            } else {
                part.at >= kept
            };
            if due {
                found(self.base + part.at as u64, Form::Split);
            }
        }
        self.kept = PAGE.min(len);
        self.window.drain(..len - self.kept);
        self.base += (len - self.kept) as u64;
    }

    /// There is nothing after the last piece.
    pub fn end(self, mut found: impl FnMut(u64, Form)) {
        let len = self.window.len();
        for part in self.finder.parts(&self.window) {
            if part.first && part.at + part.len == len {
                found(self.base + part.at as u64, Form::Split);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "sk_live_0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const NEW: &str = "sk_live_a?>b~}|{9z8y7x6w5v4u3t2s1r0q_-+/";

    fn secret(text: &str) -> Secret {
        Secret::new(text).unwrap()
    }

    fn encode(data: &[u8], alphabet: &[u8; 64]) -> String {
        let bits: Vec<u8> = data
            .iter()
            .flat_map(|b| (0..8).rev().map(move |i| b >> i & 1))
            .collect();
        bits.chunks(6)
            .map(|six| {
                let value = (0..6).fold(0, |v, i| v << 1 | six.get(i).copied().unwrap_or(0));
                char::from(alphabet[usize::from(value)])
            })
            .collect()
    }

    #[test]
    fn finds_and_replaces_every_form() {
        let mut data = format!(
            "..{OLD}..{}..{}",
            crate::secret::hex(OLD.as_bytes()),
            crate::secret::hex(OLD.as_bytes()).to_uppercase()
        )
        .into_bytes();
        let finder = Finder::new(&secret(OLD));
        let found = finder.count(&data);
        assert_eq!((found.0[&Form::Plain], found.0[&Form::Hex]), (1, 2));
        finder.rewrite(&mut data, &secret(NEW)).unwrap();
        assert!(finder.count(&data).is_empty());
        assert_eq!(Finder::new(&secret(NEW)).count(&data), found);
    }

    #[test]
    fn base64_is_replaced_to_the_bit_at_every_place() {
        for alphabet in [STANDARD, URL_SAFE] {
            for before in 0..7 {
                for after in 0..7 {
                    let text = |key: &str| {
                        let whole = [
                            &b"user:zz"[..before],
                            key.as_bytes(),
                            &b"\xff}more\n"[..after],
                        ]
                        .concat();
                        encode(&whole, alphabet)
                    };
                    let mut data = text(OLD).into_bytes();
                    let finder = Finder::new(&secret(OLD));
                    assert_eq!(finder.count(&data).total(), 1, "{before} {after}");
                    finder.rewrite(&mut data, &secret(NEW)).unwrap();
                    let got = String::from_utf8(data).unwrap();
                    // Which alphabet a text is in shows only where it has one of
                    // the two characters that differ.
                    let same = |text: &str| text.replace('-', "+").replace('_', "/");
                    assert_eq!(same(&got), same(&text(NEW)), "{before} {after}");
                }
            }
        }
    }

    /// Memory with the key cut after `cut` bytes, its end in an earlier page.
    fn split(cut: usize) -> Vec<u8> {
        let mut data = vec![0x11; PAGE * 6];
        data[PAGE * 5 - cut..PAGE * 5].copy_from_slice(&OLD.as_bytes()[..cut]);
        data[PAGE * 2..PAGE * 2 + OLD.len() - cut].copy_from_slice(&OLD.as_bytes()[cut..]);
        data
    }

    #[test]
    fn a_key_split_between_pages_is_found_and_replaced() {
        let finder = Finder::new(&secret(OLD));
        for cut in 1..OLD.len() {
            let mut data = split(cut);
            assert_eq!(finder.count(&data).0.get(&Form::Split), Some(&1), "{cut}");
            let done = finder.rewrite(&mut data, &secret(NEW)).unwrap();
            let left = OLD.len() - cut;
            if left < 4 {
                assert_eq!((done.unresolved, &data), (1, &split(cut)), "{cut}");
            } else {
                assert_eq!(
                    &data[PAGE * 2..PAGE * 2 + left],
                    &NEW.as_bytes()[cut..],
                    "{cut}"
                );
                assert_eq!(
                    &data[PAGE * 5 - cut..PAGE * 5],
                    &NEW.as_bytes()[..cut],
                    "{cut}"
                );
                assert!(finder.count(&data).is_empty());
            }
        }
    }

    #[test]
    fn a_whole_key_over_an_edge_is_not_a_split_one() {
        let mut data = vec![0; PAGE * 3];
        data[PAGE - 30..PAGE - 30 + OLD.len()].copy_from_slice(OLD.as_bytes());
        data[2 * PAGE - 10..2 * PAGE - 10 + OLD.len()].copy_from_slice(OLD.as_bytes());
        let found = Finder::new(&secret(OLD)).count(&data);
        assert_eq!(found.0, BTreeMap::from([(Form::Plain, 2)]));
    }

    #[test]
    fn keys_of_different_lengths_are_refused() {
        let mut data = OLD.as_bytes().to_vec();
        let finder = Finder::new(&secret(OLD));
        assert!(
            finder
                .rewrite(&mut data, &secret("0123456789abcdef"))
                .is_err()
        );
        assert_eq!(data, OLD.as_bytes());
    }

    #[test]
    fn pieces_give_the_same_as_the_whole() {
        let finder = Finder::new(&secret(OLD));
        let coded = crate::secret::hex(OLD.as_bytes());
        // Copies on, before and after every edge of pages and pieces.
        for shift in [0, 1, 10, 20, 39, 40, 41, 79, 80, 2000] {
            let mut data = vec![0u8; PAGE * 9];
            for page in 1..9 {
                let at = page * PAGE - shift;
                match page % 4 {
                    0 => data[at..at + 40].copy_from_slice(OLD.as_bytes()),
                    1 => data[at..at + 80].copy_from_slice(coded.as_bytes()),
                    2 => data[at..page * PAGE].copy_from_slice(&OLD.repeat(60).as_bytes()[..shift]),
                    _ => data[page * PAGE..page * PAGE + 40 - shift.min(40)]
                        .copy_from_slice(&OLD.as_bytes()[shift.min(40)..]),
                }
            }
            let last = data.len() - 25;
            data[last..].copy_from_slice(&OLD.as_bytes()[..25]);
            let whole = finder.count(&data);
            for pages in [1, 2, 3, 9] {
                let (mut found, mut places) = (Found::default(), Vec::new());
                let mut stream = finder.stream(PAGE as u64);
                let mut add = |at, form| {
                    found.add(form, 1);
                    places.push((at, form));
                };
                for piece in data.chunks(pages * PAGE) {
                    stream.feed(piece, &mut add);
                }
                stream.end(&mut add);
                assert_eq!(found, whole, "shift {shift}, {pages} pages");
                for (at, form) in places {
                    if form == Form::Plain {
                        let at = at as usize - PAGE;
                        assert_eq!(&data[at..at + 40], OLD.as_bytes());
                    }
                }
            }
        }
    }
}
