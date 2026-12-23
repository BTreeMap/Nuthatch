//! How much memory things take. Everything large is counted before it is there: whoever finds no room waits, and is
//! refused in the end. Users can leave memory for it, answers and requests cannot.

use nuthatch_core::state::{User, cost};

const MB: usize = 1 << 20;
/// Megabytes, unless whoever runs the server says otherwise, and the fewest with which the largest vault can be
/// imported and read.
pub const USUAL: usize = 256;
pub const FEWEST: usize = 192;

/// What to hand out of so many megabytes. The rest is for the program, and for what the allocator cannot fill.
pub fn limit(megabytes: usize) -> usize {
    megabytes * MB / 8 * 7
}

/// The allocator keeps freed memory for a while, because that is faster. `scarce`: from now on it gives all back at
/// once.
pub fn give_back(scarce: bool) {
    if scarce {
        // first, because without a delay the allocator no longer looks for what was freed earlier
        mimalloc::collect(true);
    }
    let milliseconds = if scarce { 0 } else { 1000 };
    mimalloc::option_set(mimalloc::sys::mi_option_purge_delay, milliseconds);
}

/// Largest vault, by `size`. An answer that shows all of it is no larger.
pub const VAULT: usize = 32 * MB;

/// Bytes of rows the reader takes on at any time, and the memory that is always kept free for that.
pub const ROWS: u64 = 4 * MB as u64;
pub const READING: usize = reading(ROWS);

/// What work on so many bytes of rows takes: the rows, and at most two copies of the vault they make.
pub const fn reading(rows: u64) -> usize {
    let rows = rows as usize;
    rows + 2 * if rows < VAULT { rows } else { VAULT }
}

/// A request takes twice its size besides: what is stored, and the row that says so. That row is copied once more on
/// its way to PostgreSQL, but then the request itself is gone.
pub const BODY: usize = 2;

/// Whether the rows of a user are worth folding, by bytes of the first and of the others. Folding more often makes
/// saves slower, more rarely makes reading slower and larger.
pub fn is_grown(base: u64, others: u64) -> bool {
    others > base.min(8 * MB as u64) + MB as u64
}

/// With more than that behind the first row, a user's changes wait until they are folded. Otherwise someone who
/// writes faster than the reader folds would end up with rows for which there is never room.
pub const BACKLOG: u64 = 16 * MB as u64;

/// Bytes of a user, but for what waits to be saved.
pub fn size(u: &User) -> usize {
    let mut all = u.bytes + cost(u.profile.len() + u.keys.len());
    for (_, p) in u.passkeys.pairs() {
        all += cost(p.public.len() + p.info.len() + p.wrapped.len());
    }
    for (_, d) in u.devices.pairs() {
        all += cost(d.secret.len() + d.info.len());
    }
    for (_, a) in u.asks.pairs() {
        all += cost(a.code.len() + a.info.len() + a.key.as_ref().map_or(0, Vec::len));
    }
    all as usize
}

/// The same with `waiting` bytes of changes, which become a row on its way to PostgreSQL.
pub fn weight(size: usize, waiting: usize) -> usize {
    1024 + size + 2 * waiting
}
