//! One connection, and what it waits for.

use super::PATIENCE;
use crate::app::{Need, Shown};
use crate::hub::Socket;
use crate::memory::BODY;
use crate::transfer::{Manner, ROOM, Transfer};
use rustix::event::epoll;
use std::os::fd::OwnedFd;

/// Room for a request without its body, and for most with one.
pub const READ: usize = 8 << 10;
/// Bytes of memory a new connection takes.
pub const EMPTY: usize = READ + 1024;

/// An answer that waits for a save.
pub struct Hold {
    pub shown: Shown,
    /// where the answer begins in `output`; nothing follows it
    pub from: usize,
    pub manner: Manner,
    /// seconds
    pub since: u64,
    /// among the loop's `held`
    pub listed: bool,
}

pub struct Conn {
    pub fd: OwnedFd,
    /// counts all connections there were
    pub number: u64,
    pub input: Vec<u8>,
    pub output: Vec<u8>,
    /// bytes of `output` the kernel has taken
    pub sent: usize,
    pub hold: Option<Hold>,
    /// what the next request needs before it can run, and since when it waits
    pub parked: Option<Need>,
    pub since: Option<u64>,
    /// bytes of the large request being read, for which memory is set aside
    pub body: usize,
    /// requests are left for when `output` is sent
    pub more: bool,
    /// close once `output` is sent
    pub last: bool,
    /// waiting for the socket to take more
    pub blocked: bool,
    /// what the kernel is to say about it
    pub watched: epoll::EventFlags,
    /// told to go on sending a body
    pub continued: bool,
    /// for live updates, once it is no longer one for requests
    pub socket: Option<Socket>,
    /// a file on its way; the next request waits until it is through
    pub transfer: Option<Box<Transfer>>,
    /// seconds: last sign of life, start of the request being read, last ping
    pub seen: u64,
    pub began: Option<u64>,
    pub pinged: u64,
    /// bytes of memory it is counted with
    pub charged: usize,
}

impl Conn {
    pub fn new(fd: OwnedFd, number: u64, time: u64) -> Conn {
        Conn {
            fd,
            number,
            input: Vec::with_capacity(READ),
            output: Vec::new(),
            sent: 0,
            hold: None,
            parked: None,
            since: None,
            body: 0,
            more: false,
            last: false,
            blocked: false,
            watched: epoll::EventFlags::IN,
            continued: false,
            socket: None,
            transfer: None,
            seen: time,
            began: None,
            pinged: time,
            charged: EMPTY,
        }
    }

    /// One after the other: the next request is run once the last answer may leave.
    pub fn takes_requests(&self) -> bool {
        !self.last
            && self.socket.is_none()
            && self.transfer.is_none()
            && self.hold.is_none()
            && self.parked.is_none()
    }

    /// The next request has waited enough.
    pub fn tired(&self, time: u64) -> bool {
        self.since.is_some_and(|since| time > since + PATIENCE)
    }

    /// The answer from here on shows this, and must not leave before it is saved.
    pub fn wait_for(&mut self, shown: Option<Shown>, from: usize, manner: Manner, time: u64) {
        if let Some(shown) = shown {
            let from = self.hold.as_ref().map_or(from, |hold| hold.from);
            self.hold = Some(Hold { shown, from, manner, since: time, listed: false });
        }
    }

    /// Bytes of memory it takes or has set aside.
    pub fn size(&self) -> usize {
        let transfer = if self.transfer.is_some() { ROOM } else { 0 };
        EMPTY - READ + self.input.capacity() + self.output.capacity() + BODY * self.body + transfer
    }
}
