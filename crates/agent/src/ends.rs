//! Zeroes what is left past the end of a layer in the pool.
//!
//! Virtax does not wipe a segment it frees, and a layer saved into it later
//! writes only what it needs. The rest of the layer's last segment still has
//! what was there before, and nobody will ever write it: a layer that is whole
//! in the pool never changes. This is Retcon's only write to the pool.
//!
//! The formats are those of `worker/storage/src/engine/format.rs` in
//! boxd-sh/virtax. Every block read here has a checksum, and each layer says
//! where it ends: anything that does not add up is refused.
//!
//! The caller holds the layer meanwhile, by a point or a machine that has it:
//! else its segments could be freed and given to another layer.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use retcon_core::wire::Kind;

use crate::pool::{BLOCK, SEGMENT, kind_of};

const BLOCKS: u64 = BLOCK as u64;
/// A stream goes on from segment to segment, past the header of each.
const ROOM: u64 = SEGMENT - BLOCKS;
/// More than the index of any machine's memory.
const MOST_INDEX: u64 = 1 << 30;

const CRC: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        let (mut value, mut bit) = (byte as u32, 0);
        while bit < 8 {
            value = if value & 1 == 1 {
                value >> 1 ^ 0x82F6_3B78
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[byte] = value;
        byte += 1;
    }
    table
};

fn crc32c(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |value, byte| {
        CRC[(value as u8 ^ byte) as usize] ^ value >> 8
    })
}

/// FNV-1a, by which a block says which layer it is of.
fn tag(name: &str) -> u64 {
    name.bytes().fold(0xCBF2_9CE4_8422_2325, |value, byte| {
        (value ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
    })
}

/// A block that Virtax wrote whole.
struct Block(Vec<u8>);

impl Block {
    fn read(file: &File, at: u64, magic: &[u8; 4]) -> Result<Option<Self>> {
        let mut block = vec![0; BLOCK];
        file.read_exact_at(&mut block, at)?;
        let block = Self(block);
        let sound = block.0.starts_with(magic)
            && block.0[4..6] == [1, 0]
            && crc32c(&block.0[..BLOCK - 4]) == block.u32(BLOCK - 4);
        Ok(sound.then_some(block))
    }

    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().expect("four bytes"))
    }

    fn u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().expect("eight bytes"))
    }
}

/// The places of a layer's segments, by kind and order.
type Places = BTreeMap<(Kind, u32), u64>;

fn places(file: &File, layer: &str) -> Result<Places> {
    let mut places = Places::new();
    let mut head = vec![0; 48 + layer.len()];
    let size = file.metadata()?.len();
    for at in (0..(size / SEGMENT)).map(|number| number * SEGMENT) {
        file.read_exact_at(&mut head, at)?;
        let len = usize::from(u16::from_le_bytes([head[40], head[41]]));
        if &head[..4] != b"VXSG" || len != layer.len() || &head[48..] != layer.as_bytes() {
            continue;
        }
        let header = Block::read(file, at, b"VXSG")?
            .filter(|header| {
                header.u64(16) == SEGMENT && header.u64(24) == at && header.u64(32) == tag(layer)
            })
            .with_context(|| format!("the header of the segment at {at} does not add up"))?;
        let name = (kind_of(header.0[6]), header.u32(8));
        ensure!(
            places.insert(name, at).is_none(),
            "two segments are its {name:?}"
        );
    }
    Ok(places)
}

/// Reads from a layer kept as a stream.
fn read(file: &File, places: &[u64], from: u64, len: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![0; usize::try_from(len)?];
    let mut done = 0;
    while done < len {
        let at = from + done;
        let place = places
            .get((at / ROOM) as usize)
            .context("a segment of it is missing")?;
        let step = (ROOM - at % ROOM).min(len - done);
        file.read_exact_at(
            &mut bytes[done as usize..(done + step) as usize],
            place + BLOCKS + at % ROOM,
        )?;
        done += step;
    }
    Ok(bytes)
}

/// Where a layer's data ends in each of its segments.
fn ends(file: &File, layer: &str) -> Result<Vec<(u64, u64)>> {
    let places = places(file, layer)?;
    let of = |kind| -> Result<Vec<u64>> {
        let these = places.iter().filter(|((each, _), _)| *each == kind);
        these
            .enumerate()
            .map(|(number, ((_, ordinal), place))| {
                ensure!(
                    *ordinal as usize == number,
                    "its segment {number} is missing"
                );
                Ok(*place)
            })
            .collect()
    };
    let (log, map, memory, state) = (
        of(Kind::DiskLog)?,
        of(Kind::DiskMap)?,
        of(Kind::Memory)?,
        of(Kind::State)?,
    );
    match (
        log.is_empty() && map.is_empty(),
        memory.is_empty(),
        state.is_empty(),
    ) {
        (false, true, true) => disk(file, layer, &log, &map),
        (true, false, true) => stream(&memory, memory_end(file, layer, &memory)?),
        (true, true, false) => stream(&state, state_end(file, layer, &state)?),
        _ => bail!("it has no segments, or of more than one sort"),
    }
}

fn stream(places: &[u64], end: u64) -> Result<Vec<(u64, u64)>> {
    ensure!(
        end.div_ceil(ROOM) == places.len() as u64,
        "it has {} segments, and ends at {end}",
        places.len()
    );
    let last = places.len() - 1;
    let within = |number| {
        if number == last {
            BLOCKS + end - last as u64 * ROOM
        } else {
            SEGMENT
        }
    };
    Ok(places
        .iter()
        .enumerate()
        .map(|(number, place)| (*place, within(number)))
        .collect())
}

/// Virtax writes the index of a layer of memory last, so one that adds up says
/// that the layer is whole.
fn memory_end(file: &File, layer: &str, places: &[u64]) -> Result<u64> {
    let head = Block::read(file, places[0] + BLOCKS, b"VXMM")?
        .filter(|head| head.u64(8) == tag(layer))
        .context("its index is not whole")?;
    let (runs, bytes, piece, data_at) = (head.u64(16), head.u64(24), head.u64(32), head.u64(40));
    ensure!(piece == 1 << 20, "its pieces are not of 1 MiB");
    let index = runs
        .checked_mul(16)
        .and_then(|runs| runs.checked_add(bytes.div_ceil(piece) * 4));
    let index = index
        .filter(|index| *index <= MOST_INDEX)
        .context("its index is too long")?;
    ensure!(
        BLOCKS + index.next_multiple_of(BLOCKS) == data_at,
        "its index does not add up"
    );
    let body = read(file, places, BLOCKS, index)?;
    ensure!(crc32c(&body) == head.u32(48), "its index is not whole");
    let held: u64 = body[..runs as usize * 16]
        .as_chunks::<16>()
        .0
        .iter()
        .map(|run| u64::from_le_bytes(run[8..].try_into().expect("eight bytes")))
        .fold(0, u64::saturating_add);
    ensure!(held == bytes, "its index does not add up");
    data_at
        .checked_add(bytes)
        .context("its index does not add up")
}

fn state_end(file: &File, layer: &str, places: &[u64]) -> Result<u64> {
    let head = Block::read(file, places[0] + BLOCKS, b"VXSV")?
        .filter(|head| head.u64(8) == tag(layer))
        .context("its header is not whole")?;
    let (len, assets) = (head.u64(16), head.u64(32));
    ensure!(len.max(assets) <= MOST_INDEX, "it is too long");
    ensure!(
        crc32c(&read(file, places, BLOCKS, len)?) == head.u32(24),
        "it is not whole"
    );
    let at = BLOCKS + len.next_multiple_of(BLOCKS);
    ensure!(
        assets == 0 || crc32c(&read(file, places, at, assets)?) == head.u32(40),
        "its assets are not whole"
    );
    Ok(at + assets)
}

/// Virtax writes a disk layer's map only once the layer is frozen for good and
/// its log is whole. The map says where the log ends. The log is read as well,
/// batch by batch, and must end at that very place.
fn disk(file: &File, layer: &str, log: &[u64], map: &[u64]) -> Result<Vec<(u64, u64)>> {
    ensure!(
        map.len() == 1,
        "it has {} map segments, not one: it may take writes still",
        map.len()
    );
    let head = Block::read(file, map[0] + BLOCKS, b"VXMP")?
        .filter(|head| head.u64(8) == tag(layer))
        .context("its map is not whole")?;
    let (log_end, batches, extents) = (head.u64(16), head.u64(24), head.u64(32));
    let body = extents.saturating_mul(24);
    let map_end = 2 * BLOCKS + body.next_multiple_of(BLOCKS);
    ensure!(
        extents > 0 && map_end <= SEGMENT,
        "its map is empty, or longer than a segment"
    );
    let mut bytes = vec![0; body as usize];
    file.read_exact_at(&mut bytes, map[0] + 2 * BLOCKS)?;
    ensure!(crc32c(&bytes) == head.u32(40), "its map is not whole");

    let mut ends = vec![(map[0], map_end)];
    let mut batch = 0;
    for place in log {
        let mut at = BLOCKS;
        while at < SEGMENT {
            let next = Block::read(file, place + at, b"VXLB")?
                .filter(|next| next.u64(8) == tag(layer) && next.u64(16) == batch)
                .map(|next| at + BLOCKS * (1 + u64::from(next.u32(24))))
                .filter(|next| *next <= SEGMENT);
            let Some(next) = next else { break };
            (at, batch) = (next, batch + 1);
        }
        ends.push((*place, at));
    }
    let read = (log.len() as u64)
        .wrapping_sub(1)
        .wrapping_mul(SEGMENT)
        .wrapping_add(ends[ends.len() - 1].1);
    ensure!(
        !log.is_empty() && batch == batches && read == log_end,
        "its log reads to {read}, and its map says {log_end}"
    );
    Ok(ends)
}

/// Zeroes what is past the end of a layer, and says how many bytes that is.
pub fn clear(pool: &Path, layer: &str) -> Result<u64> {
    let file = OpenOptions::new().read(true).write(true).open(pool)?;
    let ends = ends(&file, layer).with_context(|| format!("layer {layer} is left as it is"))?;
    let (zeros, mut cleared) = (vec![0; 4 << 20], 0);
    for (place, end) in &ends {
        let mut at = place + end;
        while at < place + SEGMENT {
            let len = (place + SEGMENT - at).min(zeros.len() as u64);
            file.write_all_at(&zeros[..len as usize], at)?;
            at += len;
        }
        cleared += SEGMENT - end;
    }
    file.sync_all()?;
    ensure!(
        self::ends(&file, layer)? == ends,
        "layer {layer} does not read as before"
    );
    Ok(cleared)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STALE: u8 = 0xAA;

    struct Pool(tempfile::NamedTempFile);

    impl Pool {
        /// Four segments, full of what was there before.
        fn new() -> Self {
            let file = tempfile::NamedTempFile::new().unwrap();
            let piece = vec![STALE; SEGMENT as usize];
            (0..4).for_each(|number| {
                file.as_file()
                    .write_all_at(&piece, number * SEGMENT)
                    .unwrap()
            });
            Self(file)
        }

        fn put(&self, at: u64, bytes: &[u8]) {
            self.0.as_file().write_all_at(bytes, at).unwrap();
        }

        fn sealed(&self, at: u64, magic: &[u8], fields: &[(usize, &[u8])]) {
            let mut block = vec![0; BLOCK];
            block[..4].copy_from_slice(magic);
            block[4] = 1;
            for (at, bytes) in fields {
                block[*at..at + bytes.len()].copy_from_slice(bytes);
            }
            let crc = crc32c(&block[..BLOCK - 4]);
            block[BLOCK - 4..].copy_from_slice(&crc.to_le_bytes());
            self.put(at, &block);
        }

        fn segment(&self, number: u64, kind: u8, ordinal: u32, layer: &str) {
            let at = number * SEGMENT;
            self.sealed(
                at,
                b"VXSG",
                &[
                    (6, &[kind]),
                    (8, &ordinal.to_le_bytes()),
                    (16, &SEGMENT.to_le_bytes()),
                    (24, &at.to_le_bytes()),
                    (32, &tag(layer).to_le_bytes()),
                    (40, &(layer.len() as u16).to_le_bytes()),
                    (48, layer.as_bytes()),
                ],
            );
        }

        /// How many bytes at the end of a segment are zero.
        fn zeros(&self, number: u64) -> u64 {
            let mut bytes = vec![0; SEGMENT as usize];
            self.0
                .as_file()
                .read_exact_at(&mut bytes, number * SEGMENT)
                .unwrap();
            bytes.iter().rev().take_while(|byte| **byte == 0).count() as u64
        }
    }

    fn memory(pool: &Pool, bytes: u64) {
        let mut body = [0u64.to_le_bytes(), bytes.to_le_bytes()].concat();
        body.extend(vec![7; bytes.div_ceil(1 << 20) as usize * 4]);
        let data_at = BLOCKS + (body.len() as u64).next_multiple_of(BLOCKS);
        pool.put(SEGMENT + 2 * BLOCKS, &body);
        pool.sealed(
            SEGMENT + BLOCKS,
            b"VXMM",
            &[
                (8, &tag("mch_a.1").to_le_bytes()),
                (16, &1u64.to_le_bytes()),
                (24, &bytes.to_le_bytes()),
                (32, &(1u64 << 20).to_le_bytes()),
                (40, &data_at.to_le_bytes()),
                (48, &crc32c(&body).to_le_bytes()),
            ],
        );
    }

    #[test]
    fn checksums_are_virtaxs() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(tag(""), 0xCBF2_9CE4_8422_2325);
    }

    #[test]
    fn a_layer_of_memory_is_cleared_past_its_end_only() {
        let pool = Pool::new();
        pool.segment(1, 3, 0, "mch_a.1");
        pool.segment(3, 3, 1, "mch_a.1");
        // The index, then data into the second segment, by 5 pages.
        memory(&pool, ROOM - 2 * BLOCKS + 5 * BLOCKS);
        assert_eq!(
            clear(pool.0.path(), "mch_a.1").unwrap(),
            SEGMENT - 6 * BLOCKS
        );
        assert_eq!((pool.zeros(3), pool.zeros(1)), (SEGMENT - 6 * BLOCKS, 0));
        assert_eq!((pool.zeros(0), pool.zeros(2)), (0, 0));
    }

    #[test]
    fn a_layer_that_is_not_whole_is_refused() {
        let pool = Pool::new();
        pool.segment(1, 3, 0, "mch_a.1");
        assert!(clear(pool.0.path(), "mch_a.1").is_err(), "no index yet");
        memory(&pool, ROOM * 2);
        assert!(
            clear(pool.0.path(), "mch_a.1").is_err(),
            "a segment is missing"
        );
        assert!(clear(pool.0.path(), "mch_b.1").is_err(), "no such layer");
        assert_eq!((0..4).map(|number| pool.zeros(number)).sum::<u64>(), 0);
    }

    #[test]
    fn a_state_is_cleared_past_its_assets() {
        let pool = Pool::new();
        pool.segment(2, 4, 0, "pnt_a");
        let (state, assets) = (vec![1; 100], vec![2; BLOCK]);
        pool.put(2 * SEGMENT + 2 * BLOCKS, &state);
        pool.put(2 * SEGMENT + 3 * BLOCKS, &assets);
        pool.sealed(
            2 * SEGMENT + BLOCKS,
            b"VXSV",
            &[
                (8, &tag("pnt_a").to_le_bytes()),
                (16, &100u64.to_le_bytes()),
                (24, &crc32c(&state).to_le_bytes()),
                (32, &BLOCKS.to_le_bytes()),
                (40, &crc32c(&assets).to_le_bytes()),
            ],
        );
        assert_eq!(clear(pool.0.path(), "pnt_a").unwrap(), SEGMENT - 4 * BLOCKS);
        assert_eq!(pool.zeros(2), SEGMENT - 4 * BLOCKS);
    }

    #[test]
    fn a_disk_layer_is_cleared_once_its_map_and_its_log_agree() {
        let (pool, layer) = (Pool::new(), "dsk_a.1");
        pool.segment(0, 1, 0, layer);
        for (batch, at) in [(0u64, BLOCKS), (1, 4 * BLOCKS)] {
            let fields: &[(usize, &[u8])] = &[
                (8, &tag(layer).to_le_bytes()),
                (16, &batch.to_le_bytes()),
                (24, &2u32.to_le_bytes()),
            ];
            pool.sealed(at, b"VXLB", fields);
        }
        assert!(
            clear(pool.0.path(), layer).is_err(),
            "it takes writes still"
        );
        pool.segment(2, 2, 0, layer);
        let body = [3; 48];
        pool.put(2 * SEGMENT + 2 * BLOCKS, &body);
        let map = |end: u64| {
            pool.sealed(
                2 * SEGMENT + BLOCKS,
                b"VXMP",
                &[
                    (8, &tag(layer).to_le_bytes()),
                    (16, &end.to_le_bytes()),
                    (24, &2u64.to_le_bytes()),
                    (32, &2u64.to_le_bytes()),
                    (40, &crc32c(&body).to_le_bytes()),
                ],
            );
        };
        map(8 * BLOCKS);
        assert!(clear(pool.0.path(), layer).is_err(), "map and log disagree");
        map(7 * BLOCKS);
        clear(pool.0.path(), layer).unwrap();
        assert_eq!(
            (pool.zeros(0), pool.zeros(2)),
            (SEGMENT - 7 * BLOCKS, SEGMENT - 3 * BLOCKS)
        );
    }
}
