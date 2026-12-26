//! Replaces a key in the files of the machine this runs in.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

use retcon_core::find::PAGE;
use retcon_core::wire::Fixed;
use retcon_core::{Finder, Found, Secret, Zeroizing};

/// Made by the kernel or by Virtax, and no files of the machine's programs.
const NOT_FILES: [&str; 5] = ["/proc", "/sys", "/dev", "/virtax", "/run/virtax"];
/// Held in memory at a time. Two pieces have a page in common, so that no copy
/// lies in neither.
const PIECE: usize = 16 << 20;

pub fn fix(root: &Path, old: &Secret, new: &Secret) -> Fixed {
    let (finder, mut fixed) = (Finder::new(old), Fixed::default());
    walk(root, &mut |path| {
        let name = || path.display().to_string();
        match file(path, &finder, new) {
            Ok(Done::Nothing) => {}
            Ok(Done::Changed(found)) => drop(fixed.changed.insert(name(), found)),
            Ok(Done::Binary) => {
                drop(fixed.left.insert(
                    name(),
                    "not a text file: a database can have checksums of its own".into(),
                ));
            }
            // Gone since it was listed.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => drop(fixed.left.insert(name(), error.to_string())),
        }
    });
    fixed
}

fn walk(directory: &Path, each: &mut impl FnMut(&Path)) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() && !NOT_FILES.iter().any(|not| path == Path::new(not)) => {
                walk(&path, each)
            }
            Ok(kind) if kind.is_file() => each(&path),
            _ => {}
        }
    }
}

enum Done {
    Nothing,
    Changed(Found),
    Binary,
}

fn file(path: &Path, finder: &Finder, new: &Secret) -> std::io::Result<Done> {
    let reading = File::open(path)?;
    let len = reading.metadata()?.len();
    let mut buffer = Zeroizing::new(vec![0; PIECE.min(len as usize)]);
    let (mut at, mut has, mut binary) = (0, false, false);
    while at < len {
        let piece = &mut buffer[..(len - at).min(PIECE as u64) as usize];
        reading.read_exact_at(piece, at)?;
        has |= !finder.hits(piece).is_empty();
        binary |= piece.contains(&0);
        at += step(piece.len(), at, len);
    }
    if !has {
        return Ok(Done::Nothing);
    }
    if binary {
        // Out of the machine's memory: there the key is replaced next, and the
        // file must not seem to have changed while it has not on the disk.
        reading.sync_all()?;
        // Safety: a call on a descriptor that is open.
        #[cfg(target_os = "linux")]
        unsafe {
            libc::posix_fadvise(reading.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
        }
        return Ok(Done::Binary);
    }
    // In place: the file keeps its owner and mode, and programs that have it
    // open see the change. Only the pages that differ are written.
    let writing = OpenOptions::new().read(true).write(true).open(path)?;
    let (mut at, mut changed) = (0, Found::default());
    while at < len {
        let size = (len - at).min(PIECE as u64) as usize;
        let mut was = Zeroizing::new(vec![0; size]);
        writing.read_exact_at(&mut was, at)?;
        let mut is = was.clone();
        changed.all(
            &finder
                .replace(&mut is, new)
                .map_err(std::io::Error::other)?,
        );
        for (page, (was, is)) in was.chunks(PAGE).zip(is.chunks(PAGE)).enumerate() {
            if was != is {
                writing.write_all_at(is, at + (page * PAGE) as u64)?;
            }
        }
        at += step(size, at, len);
    }
    writing.sync_all()?;
    Ok(Done::Changed(changed))
}

/// How far the next piece is: to the end, or a page less than this one.
fn step(size: usize, at: u64, len: u64) -> u64 {
    if at + size as u64 >= len {
        size as u64
    } else {
        (size - PAGE) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use retcon_core::Form;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const OLD: &str = "sk_live_0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const NEW: &str = "sk_live_ffffeeeeddddccccbbbbaaaa99998888";

    #[test]
    fn text_is_changed_in_place_and_the_rest_left() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        let hex = retcon_core::secret::hex(OLD.as_bytes());
        std::fs::create_dir(at("app")).unwrap();
        std::fs::write(at("app/.env"), format!("A=1\nAPI_KEY={OLD}\nHEX={hex}\n")).unwrap();
        std::fs::set_permissions(at("app/.env"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(at("app/other"), "nothing").unwrap();
        std::fs::write(at("app/data.db"), format!("\0\0{OLD}")).unwrap();
        // On the seam of two pieces, and far past it.
        let mut long = "x".repeat(2 * PIECE + 100);
        long.replace_range(PIECE - 10..PIECE + 30, OLD);
        long.replace_range(PIECE - PAGE + 5..PIECE - PAGE + 45, OLD);
        long.replace_range(2 * PIECE..2 * PIECE + 40, OLD);
        std::fs::write(at("app/log"), &long).unwrap();
        let before = std::fs::metadata(at("app/.env")).unwrap();

        let fixed = fix(
            root.path(),
            &Secret::new(OLD).unwrap(),
            &Secret::new(NEW).unwrap(),
        );
        assert_eq!(fixed.changed.len(), 2);
        assert_eq!(fixed.left.len(), 1);
        assert_eq!(
            fixed.changed[&at("app/log").display().to_string()].0[&Form::Plain],
            3
        );
        let env = std::fs::read_to_string(at("app/.env")).unwrap();
        assert_eq!(
            env,
            format!(
                "A=1\nAPI_KEY={NEW}\nHEX={}\n",
                retcon_core::secret::hex(NEW.as_bytes())
            )
        );
        assert_eq!(
            std::fs::read_to_string(at("app/log")).unwrap(),
            long.replace(OLD, NEW)
        );
        assert_eq!(
            std::fs::read(at("app/data.db")).unwrap(),
            format!("\0\0{OLD}").as_bytes()
        );
        let after = std::fs::metadata(at("app/.env")).unwrap();
        assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
    }
}
