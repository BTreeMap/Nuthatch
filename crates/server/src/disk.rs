//! The log file. Trusted: that `fdatasync` returns only once earlier writes will survive a power cut,
//! and that `rename` is atomic.

use anyhow::{Context, Result, bail};
use nuthatch_core::engine::{Block, Engine, Fault, MAGIC, restart};
use rustix::fs::fdatasync;
use rustix::io::pwritev;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, IoSlice, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The file grows by zeros, ahead of need: overwriting synced zeros costs one flush, growing a file two.
const STEP: u64 = 4 << 20;
/// Garbage worth rewriting the file for.
const SLACK: u64 = 4 << 20;

pub struct Disk {
    dir: PathBuf,
    file: File,
    /// next block goes here
    end: u64,
    /// zeros reach here
    size: u64,
    /// `end` right after the last snapshot
    base: u64,
    _lock: File,
}

impl Disk {
    pub fn open(dir: &Path) -> Result<(Disk, Engine)> {
        let lock = open(&dir.join("lock")).with_context(|| format!("open {}", dir.display()))?;
        if lock.try_lock().is_err() {
            bail!("{} is in use by another server", dir.display());
        }
        let path = dir.join("nuthatch.log");
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => MAGIC.to_vec(),
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        let found = match restart(&bytes) {
            Ok(found) => found,
            Err(Fault::Foreign) => bail!("{} is not a log this version can read", path.display()),
            Err(Fault::Damaged { at }) => bail!(
                "{} is damaged at byte {at}: changes after that point were saved and can no longer be read. \
                 Restore the file from a backup",
                path.display()
            ),
        };
        if found.torn {
            eprintln!("the last write was cut short and is dropped; no app was told it had succeeded");
        }
        let (file, size) = if found.torn || !path.exists() || found.end as u64 > SLACK {
            // `compact` below writes a clean file
            (None, 0)
        } else {
            (Some(open(&path)?), bytes.len() as u64)
        };
        let (engine, end) = (found.engine, found.end as u64);
        match file {
            Some(file) => Ok((Disk { dir: dir.into(), file, end, size, base: end, _lock: lock }, engine)),
            None => {
                let (engine, block) = engine.compact();
                let (file, end, size) = fresh(dir, &block)?;
                Ok((Disk { dir: dir.into(), file, end, size, base: end, _lock: lock }, engine))
            }
        }
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    /// Returns once the block is on disk. An error means nothing about the file can be trusted: stop the process.
    pub fn append(&mut self, block: &Block) -> Result<()> {
        let len = (block.head.len() + block.payload.len()) as u64;
        if self.end + len > self.size {
            self.grow(self.end + len)?;
        }
        write_block(&self.file, block, self.end)?;
        fdatasync(&self.file)?;
        self.end += len;
        Ok(())
    }

    /// Zeros ahead. Called when no answer waits.
    pub fn prepare(&mut self) -> Result<()> {
        if self.size - self.end < STEP / 4 {
            self.grow(self.size)?;
        }
        Ok(())
    }

    pub fn wants_compaction(&self) -> bool {
        self.end > 2 * self.base + SLACK
    }

    pub fn replace(&mut self, block: &Block) -> Result<()> {
        (self.file, self.end, self.size) = fresh(&self.dir, block)?;
        self.base = self.end;
        Ok(())
    }

    fn grow(&mut self, past: u64) -> Result<()> {
        let size = past.next_multiple_of(STEP) + STEP;
        zeros(&self.file, self.size, size)?;
        self.size = size;
        Ok(())
    }
}

fn open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)
}

fn zeros(file: &File, mut at: u64, to: u64) -> Result<()> {
    let zeros = vec![0; 1 << 20];
    while at < to {
        let n = (to - at).min(zeros.len() as u64);
        file.write_all_at(&zeros[..n as usize], at)?;
        at += n;
    }
    file.sync_all()?;
    Ok(())
}

fn write_block(file: &File, block: &Block, at: u64) -> Result<()> {
    let n = pwritev(file, &[IoSlice::new(&block.head), IoSlice::new(&block.payload)], at)?;
    if n < block.head.len() + block.payload.len() {
        let all = [block.head.as_slice(), block.payload.as_slice()].concat();
        file.write_all_at(&all[n..], at + n as u64)?;
    }
    Ok(())
}

/// A new file with one block, in place of the old one.
fn fresh(dir: &Path, block: &Block) -> Result<(File, u64, u64)> {
    let tmp = dir.join("nuthatch.log.new");
    let _ = std::fs::remove_file(&tmp);
    let mut file = open(&tmp)?;
    file.write_all(&MAGIC)?;
    write_block(&file, block, MAGIC.len() as u64)?;
    let end = (MAGIC.len() + block.head.len() + block.payload.len()) as u64;
    let size = end.next_multiple_of(STEP) + STEP;
    zeros(&file, end, size)?;
    std::fs::rename(&tmp, dir.join("nuthatch.log"))?;
    File::open(dir)?.sync_all()?;
    Ok((file, end, size))
}
