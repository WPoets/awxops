//! One lock per kind of work, so two awxops commands never change the same thing at once.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{AwxError, Result};

fn lock_dir() -> PathBuf {
    if cfg!(test) {
        return std::env::temp_dir().join(format!("awxops-test-{}", std::process::id()));
    }
    PathBuf::from("/run/awxops")
}

/// Locks this process already holds. Commands call each other, and `flock` would deadlock.
static HELD: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

#[derive(Debug)]
pub struct Lock {
    /// `None` when an outer command of this process holds the lock
    file: Option<(File, PathBuf)>,
}

impl Drop for Lock {
    fn drop(&mut self) {
        if let Some((_, path)) = &self.file {
            if let Some(held) = HELD.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                held.remove(path);
            }
        }
    }
}

/// Held while server configuration, sites or the PHP worker budget change.
pub fn config() -> Result<Lock> {
    acquire(&lock_dir(), "config", Duration::from_secs(900))
}

/// Held while a site's code or data is updated, backed up or restored.
pub fn site_data(slug: &str) -> Result<Lock> {
    acquire(&lock_dir(), &format!("site-{slug}"), Duration::from_secs(5))
}

pub fn acquire(dir: &Path, name: &str, wait: Duration) -> Result<Lock> {
    let path = dir.join(format!("{name}.lock"));
    if HELD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashSet::new)
        .contains(&path)
    {
        return Ok(Lock { file: None });
    }
    fs::create_dir_all(dir)?;
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let deadline = Instant::now() + wait;
    // SAFETY: the descriptor belongs to `file`, which outlives the call
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if Instant::now() >= deadline {
            return Err(AwxError::PreflightFailed(format!(
                "Another awxops command is still working on this ({}); try again when it is done",
                path.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    HELD.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashSet::new)
        .insert(path.clone());
    Ok(Lock {
        file: Some((file, path)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_is_shared_inside_the_process_and_exclusive_outside() {
        let dir = tempfile::tempdir().unwrap();
        let none = Duration::ZERO;
        let outer = acquire(dir.path(), "t", none).unwrap();
        let inner = acquire(dir.path(), "t", none).unwrap();
        assert!(inner.file.is_none());
        drop(inner);

        // Another open file behaves like another process
        let other = File::open(dir.path().join("t.lock")).unwrap();
        let try_lock = || unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_ne!(try_lock(), 0);
        drop(outer);
        // A program another test is just starting has a copy of the descriptor until its exec
        let released = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            try_lock() == 0
        });
        assert!(released);
        assert!(acquire(dir.path(), "t", none).is_err());
    }
}
