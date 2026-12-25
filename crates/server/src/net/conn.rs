use super::PATIENCE;
use crate::app::Need;
use crate::http::Manner;
use crate::hub::Socket;
use crate::memory::BODY;
use crate::transfer::{ROOM, Transfer};
use nuthatch_core::engine::Shown;
use rustix::event::epoll;
use std::os::fd::OwnedFd;

/// Request without body, and most with one.
pub const READ: usize = 8 << 10;
/// Memory a new connection takes.
pub const EMPTY: usize = READ + 1024;

/// Answer that waits for a save.
pub struct Hold {
    pub shown: Shown,
    /// where answer begins in `output`; nothing follows it
    pub from: usize,
    pub manner: Manner,
    /// seconds
    pub since: u64,
    /// is in loop's `held`
    pub listed: bool,
}

pub struct Conn {
    pub fd: OwnedFd,
    /// counts all connections there were
    pub number: u64,
    pub input: Vec<u8>,
    pub output: Vec<u8>,
    /// bytes of `output` that kernel has taken
    pub sent: usize,
    pub hold: Option<Hold>,
    /// what next request lacks, and since when
    pub parked: Option<Need>,
    pub since: Option<u64>,
    /// bytes set aside for large request being read
    pub body: usize,
    /// requests are left for when `output` is sent
    pub more: bool,
    /// close once `output` is sent
    pub last: bool,
    /// socket takes no more now
    pub blocked: bool,
    /// what kernel is to say about it
    pub watched: epoll::EventFlags,
    /// was sent `100 Continue`
    pub continued: bool,
    /// for live updates; no more requests then
    pub socket: Option<Socket>,
    /// next request waits until it is through
    pub transfer: Option<Box<Transfer>>,
    /// seconds: last sign of life, start of request being read, last ping
    pub seen: u64,
    pub began: Option<u64>,
    pub pinged: u64,
    /// bytes it is counted with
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

    /// Next one runs once last answer may leave.
    pub fn takes_requests(&self) -> bool {
        !self.last
            && self.socket.is_none()
            && self.transfer.is_none()
            && self.hold.is_none()
            && self.parked.is_none()
    }

    pub fn tired(&self, time: u64) -> bool {
        self.since.is_some_and(|since| time > since + PATIENCE)
    }

    /// Answer from here on shows this: must not leave before it is saved.
    pub fn wait_for(&mut self, shown: Option<Shown>, from: usize, manner: Manner, time: u64) {
        if let Some(shown) = shown {
            let from = self.hold.as_ref().map_or(from, |hold| hold.from);
            self.hold = Some(Hold { shown, from, manner, since: time, listed: false });
        }
    }

    pub fn size(&self) -> usize {
        let transfer = if self.transfer.is_some() { ROOM } else { 0 };
        EMPTY - READ + self.input.capacity() + self.output.capacity() + BODY * self.body + transfer
    }
}
