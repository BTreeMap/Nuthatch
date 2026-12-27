//! Large thing is counted before it is there. No room: request waits, refused in the end.
//! Users can leave memory, answers and requests cannot.

use nuthatch_core::state::{User, cost};

const MB: usize = 1 << 20;
/// MB: default, and least that works.
pub const USUAL: usize = 2048;
pub const FEWEST: usize = 192;

/// Rows the reader takes on at any time, and memory always kept free for that.
pub const ROWS: u64 = 4 * MB as u64;
pub const READING: usize = 3 * ROWS as usize;

/// Stored item and its row. Row is copied again on its way out, but request is gone by then.
pub const BODY: usize = 2;

#[derive(Clone, Copy)]
pub struct Limits {
    /// Rest is for program, and what allocator cannot fill.
    pub all: usize,
    /// By `size`, which also bounds answer that shows all. Rest follows, so largest vault's needs fit one at a time.
    pub vault: usize,
}

impl Limits {
    pub fn of(megabytes: usize) -> Limits {
        Limits { all: megabytes * MB / 8 * 7, vault: (megabytes * MB / 8).min(256 * MB) }
    }

    /// Not for files. Proxy may allow less.
    pub fn body(&self) -> usize {
        self.vault.min(100 * MB)
    }

    /// Rows, and two copies of vault they make at most.
    pub fn reading(&self, rows: u64) -> usize {
        rows as usize + 2 * self.vault.min(rows as usize)
    }

    /// Worth folding. More often = slower saves, less often = slower, larger reads.
    pub fn is_grown(&self, base: u64, others: u64) -> bool {
        others > base.min(self.vault as u64 / 4) + MB as u64
    }

    /// User's changes wait for fold. Else fast writer ends up with rows there is never room for.
    pub fn is_piled(&self, others: u64) -> bool {
        others > self.vault as u64 / 2
    }
}

/// Allocator keeps freed memory for a while: faster. `scarce`: gives back at once.
pub fn give_back(scarce: bool) {
    if scarce {
        // first: without delay allocator no longer looks for what was freed earlier
        mimalloc::collect(true);
    }
    let milliseconds = if scarce { 0 } else { 1000 };
    mimalloc::option_set(mimalloc::sys::mi_option_purge_delay, milliseconds);
}

/// Without what waits to be saved.
pub fn size(u: &User) -> usize {
    let mut all = u.bytes + cost(u.profile.len() + u.keys.len());
    for (_, p) in u.passkeys.pairs() {
        all += cost(p.public.len() + p.info.len() + p.wrapped.len());
    }
    for (_, session) in u.devices.pairs() {
        all += cost(session.secret().len() + session.device().map_or(0, |d| d.info.len()));
    }
    for (_, a) in u.asks.pairs() {
        all += cost(a.code.len() + a.info.len() + a.key.as_ref().map_or(0, Vec::len));
    }
    all as usize
}

/// `waiting` bytes become a row on its way to PostgreSQL.
pub fn weight(size: usize, waiting: usize) -> usize {
    1024 + size + 2 * waiting
}
