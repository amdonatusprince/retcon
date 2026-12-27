//! Rewrites the memory of a machine through the process that runs it.
//!
//! The host module has a call that writes, but refuses it while the machine's
//! process has the memory. So the process's own descriptor of that memory is
//! taken with `pidfd_getfd` and mapped here a second time.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use retcon_core::find::Rewritten;
use retcon_core::{Finder, Secret};

use crate::held;
use crate::memory::Module;

const PROGRAM: &str = "virtax-vmm";
const MEMORY: &str = "virtax-memory";

/// The process that runs the machine: the one that has its network devices
/// open. Its command line does not name the machine, as Virtax starts these
/// processes ahead of time. Exactly one must match: writing into another
/// machine's memory would be far worse than stopping here.
fn process_of(machine: &str) -> Result<i32> {
    let machines = held::machines()?;
    let this = machines
        .get(machine)
        .with_context(|| format!("machine {machine} does not run on this worker"))?;
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        // A process may end while it is looked at.
        let runs = std::fs::read_link(format!("/proc/{pid}/exe"));
        if !runs.is_ok_and(|exe| exe.to_string_lossy().contains(PROGRAM)) {
            continue;
        }
        let taps = taps_of(pid);
        let is = match this.taps[..] {
            // It has none: it is the one that runs a machine, and has none.
            [] => taps.is_empty() && memory_number(pid).is_ok(),
            _ => taps.iter().any(|tap| this.taps.contains(tap)),
        };
        if is {
            found.push(pid);
        }
    }
    // Several may have none. Then the memory itself tells: that of the machine,
    // as the host module gives it, is what its process has mapped.
    if this.taps.is_empty() {
        let mut same = Vec::new();
        for pid in found {
            if has_memory_of(pid, this)? {
                same.push(pid);
            }
        }
        found = same;
    }
    match found[..] {
        [pid] => Ok(pid),
        _ => bail!(
            "{} processes could be that of machine {machine}, not one",
            found.len()
        ),
    }
}

/// Whether the process has the machine's memory, byte for byte. The machine is
/// paused, and others that run differ from it.
fn has_memory_of(pid: i32, machine: &held::Machine) -> Result<bool> {
    // Virtax may end or give memory to such a process while it is looked at.
    let (Ok(memory), Ok(stretches)) = (memory_of(pid), stretches(pid)) else {
        return Ok(false);
    };
    let sizes = |all: &mut dyn Iterator<Item = u64>| all.collect::<Vec<_>>();
    if sizes(&mut machine.regions.iter().map(|region| region.size))
        != sizes(&mut stretches.iter().map(|(_, size)| *size as u64))
    {
        return Ok(false);
    }
    let module = Module::open()?;
    for (region, (offset, size)) in machine.regions.iter().zip(stretches) {
        let mut mapping = Mapping::new(&memory, offset, size)?;
        let bytes = mapping.bytes();
        let (mut at, mut same) = (0, true);
        module.read_whole(region, |piece| {
            same = same && bytes[at..at + piece.len()] == *piece;
            at += piece.len();
        })?;
        if !same {
            return Ok(false);
        }
    }
    Ok(true)
}

fn taps_of(pid: i32) -> Vec<String> {
    let open = std::fs::read_dir(format!("/proc/{pid}/fdinfo"));
    open.into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .filter_map(|info| {
            let mut taps = info.lines().filter_map(|line| line.strip_prefix("iff:"));
            taps.next().map(|tap| tap.trim().to_owned())
        })
        .collect()
}

fn memory_number(pid: i32) -> Result<i32> {
    let mut open = std::fs::read_dir(format!("/proc/{pid}/fd"))?.flatten();
    let is_memory = |path: PathBuf| path.to_string_lossy().contains(MEMORY);
    open.find(|entry| std::fs::read_link(entry.path()).is_ok_and(is_memory))
        .and_then(|entry| entry.file_name().to_str()?.parse().ok())
        .with_context(|| format!("process {pid} has no machine memory open"))
}

/// The process's own descriptor of the machine's memory.
fn memory_of(pid: i32) -> Result<OwnedFd> {
    let number = memory_number(pid)?;
    // Safety: both calls make a descriptor that is ours alone, or fail.
    unsafe {
        let process = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        ensure!(
            process >= 0,
            "pidfd_open: {}",
            std::io::Error::last_os_error()
        );
        let process = OwnedFd::from_raw_fd(process as i32);
        let memory = libc::syscall(libc::SYS_pidfd_getfd, process.as_raw_fd(), number, 0);
        ensure!(
            memory >= 0,
            "pidfd_getfd: {}",
            std::io::Error::last_os_error()
        );
        Ok(OwnedFd::from_raw_fd(memory as i32))
    }
}

/// Where the process maps the machine's memory: offset and size, each once.
fn stretches(pid: i32) -> Result<Vec<(i64, usize)>> {
    let maps = std::io::read_to_string(File::open(format!("/proc/{pid}/maps"))?)?;
    let mut found = std::collections::BTreeMap::new();
    for line in maps.lines().filter(|line| line.contains(MEMORY)) {
        let mut words = line.split_whitespace();
        let read = |text: &str| i64::from_str_radix(text, 16).context("reading a process's maps");
        let (from, to) = words
            .next()
            .and_then(|span| span.split_once('-'))
            .context("a map without a span")?;
        let offset = read(words.nth(1).context("a map without an offset")?)?;
        found.insert(offset, (read(to)? - read(from)?) as usize);
    }
    ensure!(!found.is_empty(), "process {pid} maps no machine memory");
    Ok(found.into_iter().collect())
}

struct Mapping(*mut libc::c_void, usize);

impl Mapping {
    fn new(memory: &OwnedFd, offset: i64, size: usize) -> Result<Self> {
        let access = libc::PROT_READ | libc::PROT_WRITE;
        // Safety: a new mapping where the kernel puts it, which is ours.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                access,
                libc::MAP_SHARED,
                memory.as_raw_fd(),
                offset,
            )
        };
        ensure!(
            at != libc::MAP_FAILED,
            "mapping the machine's memory: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self(at, size))
    }

    fn bytes(&mut self) -> &mut [u8] {
        // Safety: the mapping is this long until it is dropped. The machine is
        // paused, so that nothing of it writes meanwhile.
        unsafe { std::slice::from_raw_parts_mut(self.0.cast(), self.1) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // Safety: it is ours, and nothing borrows it any more.
        unsafe { libc::munmap(self.0, self.1) };
    }
}

pub fn rewrite(machine: &str, old: &Secret, new: &Secret) -> Result<Rewritten> {
    let pid = match process_of(machine) {
        // Where there is no key, there is nothing to write.
        Err(_) if crate::memory::scan(machine, old)?.seen.is_empty() => {
            return Ok(Rewritten::default());
        }
        found => found?,
    };
    let finder = Finder::new(old);
    let memory = memory_of(pid)?;
    // The process may have ended and its number been given away meanwhile.
    ensure!(
        process_of(machine)? == pid,
        "machine {machine} went to another process"
    );
    let mut done = Rewritten::default();
    for (offset, size) in stretches(pid)? {
        let mut mapping = Mapping::new(&memory, offset, size)?;
        let some = finder
            .rewrite(mapping.bytes(), new)
            .map_err(anyhow::Error::msg)?;
        done.changed.all(&some.changed);
        done.unresolved += some.unresolved;
    }
    Ok(done)
}
