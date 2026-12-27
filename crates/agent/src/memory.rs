//! Reads the memory of machines through Virtax's host module.
//!
//! The structs are those of `worker/kernel/src/abi.rs` in boxd-sh/virtax,
//! ABI 2. The module checks the size of each, which is part of the call.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use retcon_core::find::PAGE;
use retcon_core::mark::Mark;
use retcon_core::wire::{ByName, Scanned};
use retcon_core::{Finder, Found, Secret};

use crate::held;

pub const CONTROL: &str = "/dev/virtax-control";
/// Where the module says which ABI it has.
const ABI: &str = "/sys/module/virtax_host/parameters/abi";
/// Read at a time.
const PIECE: usize = 4 << 20;

type Name = [u8; 64];

#[repr(C)]
#[derive(Clone, Copy)]
struct Layer {
    name: Name,
    is: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Region {
    name: Name,
    size: u64,
    depth: u32,
    reserved: u32,
    chain: [Layer; 64],
}

#[repr(C)]
struct Create {
    size: u64,
    depth: u32,
    failure: u32,
    over: [Name; 64],
    own: Name,
    missing: Name,
    region: Region,
}

#[repr(C)]
struct Read {
    region: Name,
    from: u64,
    size: u64,
    buffer: u64,
    zeros: u64,
    capacity: u64,
    count: u64,
    failure: u32,
    reserved: u32,
}

#[repr(C)]
struct Named {
    name: Name,
    failure: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Run {
    from: u64,
    size: u64,
}

/// A call of the module: its number, and where it says a failure.
trait Call {
    const NUMBER: u32;
    const WHAT: &'static str;
    fn failure(&self) -> u32;
}

macro_rules! calls {
    ($($what:ident $number:literal $said:literal;)*) => {$(
        impl Call for $what {
            const NUMBER: u32 = $number;
            const WHAT: &'static str = $said;
            fn failure(&self) -> u32 { self.failure }
        }
    )*};
}
calls! { Create 2 "making a region"; Read 14 "reading a region"; }

const REMOVE_REGION: u32 = 9;
const REMOVE_LAYER: u32 = 10;

fn name(text: &str) -> Result<Name> {
    let mut name = [0; 64];
    // The last byte ends it.
    anyhow::ensure!(text.len() < name.len(), "{text} is too long a name");
    name[..text.len()].copy_from_slice(text.as_bytes());
    Ok(name)
}

pub struct Module(File);

/// Whether the module is one whose structs are those here.
pub fn known_module() -> Result<()> {
    let abi = std::fs::read_to_string(ABI).with_context(|| format!("reading {ABI}"))?;
    anyhow::ensure!(
        abi.trim() == "2",
        "the host module has ABI {}, and this agent knows 2",
        abi.trim()
    );
    Ok(())
}

impl Module {
    pub fn open() -> Result<Self> {
        known_module()?;
        let file = OpenOptions::new().read(true).write(true).open(CONTROL);
        Ok(Self(file.with_context(|| format!("opening {CONTROL}"))?))
    }

    fn ask<T>(&self, number: u32, what: &mut T) -> std::io::Result<()> {
        let request = 3 << 30 | (size_of::<T>() as u32) << 16 | u32::from(b'x') << 8 | number;
        // Safety: the module reads and writes a T, whose size the request has.
        match unsafe { libc::ioctl(self.0.as_raw_fd(), request as _, std::ptr::from_mut(what)) } {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    fn call<T: Call>(&self, what: &mut T) -> Result<()> {
        self.ask(T::NUMBER, what).context(T::WHAT)?;
        match what.failure() {
            0 => Ok(()),
            failure => bail!("{}: the host module says {failure}", T::WHAT),
        }
    }

    fn remove(&self, number: u32, name: Name) -> std::io::Result<()> {
        self.ask(
            number,
            &mut Named {
                name,
                failure: 0,
                reserved: 0,
            },
        )
    }

    /// Reads a region from its start to its end, zeros and all.
    fn read(&self, region: Name, size: u64, mut each: impl FnMut(&[u8])) -> Result<()> {
        let mut buffer = vec![0u8; PIECE];
        let mut zeros = vec![Run::default(); PIECE / PAGE / 2 + 1];
        let mut from = 0;
        while from < size {
            let len = (size - from).min(PIECE as u64) as usize;
            // Runs of zeros are only named, not written.
            buffer[..len].fill(0);
            self.call(&mut Read {
                region,
                from,
                size: len as u64,
                buffer: buffer.as_mut_ptr() as u64,
                zeros: zeros.as_mut_ptr() as u64,
                capacity: zeros.len() as u64,
                count: 0,
                failure: 0,
                reserved: 0,
            })?;
            each(&buffer[..len]);
            from += len as u64;
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    pub fn read_whole(&self, region: &held::Region, each: impl FnMut(&[u8])) -> Result<()> {
        self.read(name(&region.name)?, region.size, each)
    }

    fn count(&self, region: Name, size: u64, finder: &Finder) -> Result<Found> {
        let mut found = Found::default();
        let mut stream = finder.stream(0);
        self.read(region, size, |piece| {
            stream.feed(piece, |_, form| found.add(form, 1))
        })?;
        stream.end(|_, form| found.add(form, 1));
        Ok(found)
    }

    fn count_layer(&self, layer: &str, size: u64, finder: &Finder) -> Result<Found> {
        self.alone(layer, size, |region| self.count(region, size, finder))
    }

    /// Copies of each marked key in a layer.
    pub fn count_marks(&self, layer: &str, size: u64, marks: &[Mark]) -> Result<ByName<Found>> {
        self.alone(layer, size, |region| {
            let keep = marks.iter().map(Mark::longest).max().unwrap_or(0);
            let (mut window, mut found) = (Vec::new(), ByName::<Found>::new());
            self.read(region, size, |piece| {
                // Most of a layer is empty.
                if piece.iter().all(|byte| *byte == 0) {
                    window.clear();
                    return;
                }
                let from = window.len();
                window.extend_from_slice(piece);
                for mark in marks {
                    let copies = mark.count(&window, from);
                    if !copies.is_empty() {
                        found.entry(mark.key.clone()).or_default().all(&copies);
                    }
                }
                window.drain(..window.len().saturating_sub(keep));
            })?;
            Ok(found)
        })
    }

    /// One layer alone, through a region of our own that lies on it only.
    fn alone<T>(&self, layer: &str, size: u64, look: impl FnOnce(Name) -> Result<T>) -> Result<T> {
        static MADE: AtomicU64 = AtomicU64::new(0);
        let number = MADE.fetch_add(1, Ordering::Relaxed);
        let own = name(&format!("retcon.{}.{number:x}", std::process::id()))?;
        let empty = Layer {
            name: [0; 64],
            is: 0,
            reserved: 0,
        };
        let mut create = Box::new(Create {
            size,
            depth: 1,
            failure: 0,
            over: [[0; 64]; 64],
            own,
            missing: [0; 64],
            region: Region {
                name: [0; 64],
                size: 0,
                depth: 0,
                reserved: 0,
                chain: [empty; 64],
            },
        });
        create.over[0] = name(layer)?;
        self.call(&mut *create)
            .with_context(|| format!("layer {layer}"))?;
        let region = create.region.name;
        let found = look(region);
        self.remove(REMOVE_REGION, region)
            .and_then(|()| self.remove(REMOVE_LAYER, own))
            .context("removing the region a layer was read through")?;
        found
    }
}

pub fn layers(machine: &str) -> Result<Vec<Vec<String>>> {
    let regions = held::machine(machine)?.regions;
    Ok(regions.into_iter().map(|region| region.under).collect())
}

pub fn scan(machine: &str, key: &Secret) -> Result<Scanned> {
    let (module, finder) = (Module::open()?, Finder::new(key));
    let mut scanned = Scanned::default();
    for region in held::machine(machine)?.regions {
        scanned
            .seen
            .all(&module.count(name(&region.name)?, region.size, &finder)?);
        for layer in &region.under {
            let found = module.count_layer(layer, region.size, &finder)?;
            scanned.layers.entry(layer.clone()).or_default().all(&found);
        }
    }
    Ok(scanned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structs_are_as_long_as_the_modules() {
        let region = 64 + 8 + 8 + 64 * 72;
        assert_eq!(size_of::<Region>(), region);
        assert_eq!(size_of::<Create>(), 16 + 64 * 64 + 64 + 64 + region);
        assert_eq!(size_of::<Read>(), 64 + 6 * 8 + 8);
        assert_eq!(size_of::<Named>(), 72);
    }
}
