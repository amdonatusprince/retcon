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

const PROGRAM: &str = "virtax-vmm";
const MEMORY: &str = "virtax-memory";

/// The process that runs the machine: the one that has its network devices
/// open. Its command line does not name the machine, as Virtax starts these
/// processes ahead of time. Exactly one must match: writing into another
/// machine's memory would be far worse than stopping here.
fn process_of(machine: &str) -> Result<i32> {
    let taps = held::machine(machine)?.taps;
    ensure!(
        !taps.is_empty(),
        "machine {machine} has no network device to tell its process by"
    );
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
        if runs.is_ok_and(|exe| exe.to_string_lossy().contains(PROGRAM)) && has_one_of(pid, &taps) {
            found.push(pid);
        }
    }
    match found[..] {
        [pid] => Ok(pid),
        _ => bail!(
            "{} processes have the network devices of machine {machine}, not one",
            found.len()
        ),
    }
}

fn has_one_of(pid: i32, taps: &[String]) -> bool {
    let Ok(open) = std::fs::read_dir(format!("/proc/{pid}/fdinfo")) else {
        return false;
    };
    open.flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .any(|info| {
            let mut tap = info.lines().filter_map(|line| line.strip_prefix("iff:"));
            tap.any(|tap| taps.iter().any(|each| each == tap.trim()))
        })
}

/// The process's own descriptor of the machine's memory.
fn memory_of(pid: i32) -> Result<OwnedFd> {
    let mut open = std::fs::read_dir(format!("/proc/{pid}/fd"))?.flatten();
    let is_memory = |path: PathBuf| path.to_string_lossy().contains(MEMORY);
    let number: i32 = open
        .find(|entry| std::fs::read_link(entry.path()).is_ok_and(is_memory))
        .and_then(|entry| entry.file_name().to_str()?.parse().ok())
        .with_context(|| format!("process {pid} has no machine memory open"))?;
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
    let (pid, finder) = (process_of(machine)?, Finder::new(old));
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
