//! Reads the pool: the file in which Virtax keeps every disk, and the memory of
//! points and sleeping machines, in segments of 64 MiB.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

use anyhow::{Context, Result};
use retcon_core::wire::{ByName, Kind, Segment, Traced, Watched};
use retcon_core::{Finder, Found, Secret};

use crate::held::{self, Machines};

pub const ROOT: &str = "/var/lib/virtax";
pub const FILE: &str = "/var/lib/virtax/pool.img";
pub const SEGMENT: u64 = 64 << 20;
pub const BLOCK: usize = 4096;
const PIECE: u64 = 16 << 20;

/// The next stretch of a file that holds data, from `at`.
fn data(file: &File, at: u64) -> std::io::Result<Option<(u64, u64)>> {
    let seek = |at: u64, whence| {
        // Safety: it changes nothing but where the file is read from, and
        // every read here says where it reads.
        match unsafe { libc::lseek(file.as_raw_fd(), at as libc::off_t, whence) } {
            -1 => Err(std::io::Error::last_os_error()),
            place => Ok(place as u64),
        }
    };
    match seek(at, libc::SEEK_DATA) {
        Ok(from) => Ok(Some((from, seek(from, libc::SEEK_HOLE)?))),
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Says where each copy in a file is. Holes are not read.
fn find(path: &Path, finder: &Finder, mut found: impl FnMut(u64, retcon_core::Form)) -> Result<()> {
    let reading = || format!("reading {}", path.display());
    let file = File::open(path).with_context(reading)?;
    let end = file.metadata()?.len();
    let (mut at, mut buffer) = (0, vec![0; PIECE as usize]);
    while let Some((from, to)) = data(&file, at).with_context(reading)? {
        // A file system may begin a stretch between two pages.
        let mut from = from / BLOCK as u64 * BLOCK as u64;
        let to = to.min(end);
        let mut stream = finder.stream(from);
        while from < to {
            let piece = &mut buffer[..(to - from).min(PIECE) as usize];
            file.read_exact_at(piece, from).with_context(reading)?;
            stream.feed(piece, &mut found);
            from += piece.len() as u64;
        }
        stream.end(&mut found);
        if to >= end {
            break;
        }
        at = to;
    }
    Ok(())
}

pub fn kind_of(byte: u8) -> Kind {
    match byte {
        1 => Kind::DiskLog,
        2 => Kind::DiskMap,
        3 => Kind::Memory,
        4 => Kind::State,
        5 => Kind::Checkpoint,
        _ => Kind::None,
    }
}

/// The layer a segment was last begun for, as its header says.
fn owner(file: &File, segment: u64) -> Result<(Kind, String)> {
    let mut block = [0; BLOCK];
    file.read_exact_at(&mut block, segment * SEGMENT)?;
    if &block[..4] != b"VXSG" {
        return Ok((Kind::None, String::new()));
    }
    let kind = kind_of(block[6]);
    let len = usize::from(u16::from_le_bytes([block[40], block[41]])).min(BLOCK - 48);
    Ok((
        kind,
        String::from_utf8_lossy(&block[48..48 + len]).into_owned(),
    ))
}

/// The layers that have checkpoint segments, by how many.
pub fn checkpoints(pool: &Path) -> Result<ByName<u64>> {
    let file = File::open(pool)?;
    let mut found = ByName::new();
    for segment in 0..file.metadata()?.len() / SEGMENT {
        if let (Kind::Checkpoint, layer) = owner(&file, segment)? {
            *found.entry(layer).or_default() += 1;
        }
    }
    Ok(found)
}

/// Much less to read than a trace, for a wipe that asks after each step. A copy
/// that goes on in the next segment is left to the trace.
pub fn watch(pool: &Path, key: &Secret, numbers: &[u64]) -> Result<Watched> {
    let (file, finder) = (File::open(pool)?, Finder::new(key));
    let mut watched = Watched::default();
    let mut buffer = vec![0; PIECE as usize];
    for number in numbers {
        let mut stream = finder.stream(0);
        for piece in 0..SEGMENT / PIECE {
            file.read_exact_at(&mut buffer, number * SEGMENT + piece * PIECE)?;
            stream.feed(&buffer, |_, _| watched.copies += 1);
        }
        stream.end(|_, _| watched.copies += 1);
    }
    for segment in 0..file.metadata()?.len() / SEGMENT {
        let (kind, layer) = owner(&file, segment)?;
        watched.owners.push(format!("{kind:?} {layer}"));
    }
    Ok(watched)
}

/// The machines that have a layer: under their memory, or begun for a disk of
/// theirs, whose layers are named after it.
fn having(machines: &Machines, kind: Kind, layer: &str) -> Vec<String> {
    let disk = layer.split('.').next().unwrap_or(layer);
    let has = |machine: &held::Machine| {
        let mut under = machine.regions.iter().flat_map(|region| &region.under);
        under.any(|each| each == layer)
            || (kind.is_disk() || kind == Kind::Checkpoint)
                && machine.volumes.iter().any(|each| each == disk)
    };
    machines
        .iter()
        .filter(|(_, machine)| has(machine))
        .map(|(id, _)| id.clone())
        .collect()
}

fn segments(path: &Path, finder: &Finder, machines: &Machines) -> Result<Vec<Segment>> {
    let mut copies: BTreeMap<u64, Found> = BTreeMap::new();
    find(path, finder, |at, form| {
        copies.entry(at / SEGMENT).or_default().add(form, 1)
    })?;
    let file = File::open(path)?;
    let segment = |(number, copies)| {
        let (kind, layer) = owner(&file, number)?;
        let machines = having(machines, kind, &layer);
        Ok(Segment {
            number,
            kind,
            layer,
            copies,
            machines,
        })
    };
    copies.into_iter().map(segment).collect()
}

fn beside(directory: &Path, pool: &Path, finder: &Finder, found: &mut ByName<Found>) -> Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let (path, kind) = (entry.path(), entry.file_type()?);
        if kind.is_dir() {
            beside(&path, pool, finder, found)?;
        } else if kind.is_file() && path != pool {
            let mut copies = Found::default();
            match find(&path, finder, |_, form| copies.add(form, 1)) {
                // Let go while we looked.
                Err(_) if !path.exists() => {}
                Err(error) => return Err(error),
                Ok(()) if copies.is_empty() => {}
                Ok(()) => {
                    found.insert(path.display().to_string(), copies);
                }
            }
        }
    }
    Ok(())
}

pub fn trace(pool: &Path, key: &Secret) -> Result<Traced> {
    let finder = Finder::new(key);
    let mut traced = Traced {
        segments: segments(pool, &finder, &held::machines()?)?,
        beside: ByName::new(),
    };
    beside(Path::new(ROOT), pool, &finder, &mut traced.beside)?;
    Ok(traced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use retcon_core::Form;

    const KEY: &str = "sk_live_0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    fn header(kind: u8, layer: &str) -> Vec<u8> {
        let mut block = vec![0; BLOCK];
        block[..4].copy_from_slice(b"VXSG");
        block[6] = kind;
        block[40..42].copy_from_slice(&(layer.len() as u16).to_le_bytes());
        block[48..48 + layer.len()].copy_from_slice(layer.as_bytes());
        block
    }

    #[test]
    fn copies_are_told_by_segment_and_by_who_has_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pool");
        let file = File::create(&path).unwrap();
        file.set_len(SEGMENT * 6).unwrap();
        let put = |segment: u64, at: u64, bytes: &[u8]| {
            file.write_all_at(bytes, segment * SEGMENT + at).unwrap()
        };
        put(1, 0, &header(3, "mch_a.1"));
        put(1, SEGMENT - 40, KEY.as_bytes());
        put(3, 0, &header(1, "dsk_b.7"));
        put(3, 9000, KEY.as_bytes());
        put(3, PIECE - 7, KEY.as_bytes());
        put(4, 70_000, KEY.as_bytes());
        let key = Secret::new(KEY).unwrap();
        let watched = watch(&path, &key, &[1, 3]).unwrap();
        assert_eq!((watched.copies, watched.owners.len()), (3, 6));
        assert_eq!(watched.owners[3], "DiskLog dsk_b.7");
        assert_eq!(watch(&path, &key, &[2]).unwrap().copies, 0);
        let machines: Machines = serde_json::from_str(
            r#"{"mch_a":{"regions":[{"name":"r","at":0,"size":1,"under":["mch_a.1"],"own":"x"}],"taps":[],"volumes":["dsk_a"]},
                "mch_b":{"regions":[],"taps":["t"],"volumes":["dsk_b"]}}"#,
        )
        .unwrap();
        let finder = Finder::new(&Secret::new(KEY).unwrap());
        let found = segments(&path, &finder, &machines).unwrap();
        let told: Vec<_> = found
            .iter()
            .map(|s| {
                (
                    s.number,
                    s.kind,
                    s.copies.0[&Form::Plain],
                    s.machines.join(","),
                )
            })
            .collect();
        assert_eq!(
            told,
            [
                (1, Kind::Memory, 1, "mch_a".into()),
                (3, Kind::DiskLog, 2, "mch_b".into()),
                (4, Kind::None, 1, String::new()),
            ]
        );
    }
}
