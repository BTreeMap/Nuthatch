//! Live updates: WebSocket frames holding SignalR's MessagePack messages.

use crate::text::{b64_standard, uuid_text};
use nuthatch_core::crypto::sha1;
use nuthatch_core::state::Claims;

/// The apps' numbers for what happened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Topic {
    CipherUpdated = 0,
    CipherCreated = 1,
    CipherErased = 2,
    FolderErased = 3,
    Vault = 5,
    FolderCreated = 7,
    FolderUpdated = 8,
    SignedOut = 11,
    Asked = 15,
    Answered = 16,
}

/// Who a socket belongs to.
pub enum Seat {
    /// a signed-in device
    User(Claims),
    /// a device waiting for this user to approve this request, until its end
    Guest { uid: u128, rq: u128, until: u64 },
}

pub struct Push {
    pub uid: u128,
    /// goes to the device waiting on `id` instead of the user's devices
    pub guest: bool,
    /// goes to this device only
    pub only: Option<u128>,
    pub topic: Topic,
    pub id: u128,
    /// device that caused it; it skips its own echo
    pub by: Option<u128>,
    pub at: u64,
    /// phones are to hear of it too
    pub phones: bool,
}

impl Push {
    pub fn vault(c: &Claims, topic: Topic, id: u128, at: u64) -> Push {
        Push { uid: c.uid, guest: false, only: None, topic, id, by: Some(c.dev), at, phones: false }
    }

    pub fn account(uid: u128, topic: Topic, id: u128, at: u64) -> Push {
        Push { uid, guest: false, only: None, topic, id, by: None, at, phones: false }
    }

    pub fn device(uid: u128, dev: u128, topic: Topic, at: u64) -> Push {
        Push { uid, guest: false, only: Some(dev), topic, id: 0, by: None, at, phones: false }
    }

    pub fn guest(uid: u128, rq: u128, at: u64) -> Push {
        Push { uid, guest: true, only: None, topic: Topic::Answered, id: rq, by: None, at, phones: false }
    }

    pub fn reaches(&self, seat: &Seat) -> bool {
        match seat {
            Seat::User(c) => !self.guest && c.uid == self.uid && self.only.is_none_or(|dev| dev == c.dev),
            Seat::Guest { rq, .. } => self.guest && *rq == self.id,
        }
    }

    /// One WebSocket frame. SignalR invocation: `[1, {}, nil, target, [{ContextId, Type, Payload}]]`.
    pub fn frame(&self) -> Vec<u8> {
        let mut m = vec![0x95, 0x01, 0x80, 0xc0];
        // the app's spelling
        text(&mut m, if self.guest { "AuthRequestResponseRecieved" } else { "ReceiveMessage" });
        m.extend([0x91, 0x84]);
        text(&mut m, "ContextId");
        match self.by {
            Some(dev) => text(&mut m, &uuid_text(dev)),
            None => m.push(0xc0),
        }
        text(&mut m, "Type");
        m.push(self.topic as u8);
        text(&mut m, "UserId");
        text(&mut m, &uuid_text(self.uid));
        text(&mut m, "Payload");
        m.push(if self.id == 0 { 0x82 } else { 0x84 });
        text(&mut m, "UserId");
        text(&mut m, &uuid_text(self.uid));
        text(&mut m, "Date");
        time(&mut m, self.at);
        if self.id != 0 {
            text(&mut m, "Id");
            text(&mut m, &uuid_text(self.id));
            text(&mut m, "RevisionDate");
            time(&mut m, self.at);
        }
        binary(&signalr(&m))
    }
}

fn text(m: &mut Vec<u8>, s: &str) {
    if s.len() < 32 {
        m.push(0xa0 | s.len() as u8);
    } else {
        m.extend([0xd9, s.len() as u8]);
    }
    m.extend_from_slice(s.as_bytes());
}

/// MessagePack timestamp, 64-bit form.
fn time(m: &mut Vec<u8>, ms: u64) {
    m.extend([0xd7, 0xff]);
    m.extend((((ms % 1000 * 1_000_000) << 34) | (ms / 1000)).to_be_bytes());
}

/// SignalR puts a length in front of each binary message, seven bits to a byte.
fn signalr(m: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(m.len() + 2);
    let mut n = m.len();
    while n > 127 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(m);
    out
}

fn frame(op: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | op];
    if body.len() < 126 {
        out.push(body.len() as u8);
    } else {
        out.push(126);
        out.extend((body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn binary(body: &[u8]) -> Vec<u8> {
    frame(2, body)
}

/// SignalR's own ping. Without one every half minute the apps hang up.
pub fn ping() -> Vec<u8> {
    binary(&[0x02, 0x91, 0x06])
}

pub fn accept(key: &[u8]) -> String {
    b64_standard(&sha1(&[key, b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"].concat()))
}

/// Largest message an app has reason to send.
const MAX_FRAME: usize = 4096;

/// Answer to SignalR's handshake.
const HELLO: &[u8] = b"\x82\x03{}\x1e";

/// A socket for live updates. The app takes them once its handshake is answered. A signed-in device then syncs, which
/// brings all from before. A waiting one does not, so it is told if its request is approved already.
pub struct Socket {
    pub seat: Seat,
    asked: bool,
    answered: bool,
    /// a waiting device has heard all it waits for
    done: bool,
}

impl Socket {
    pub fn new(seat: Seat) -> Socket {
        Socket { seat, asked: false, answered: false, done: false }
    }

    /// The app sent its handshake and has no answer.
    pub fn waits(&self) -> bool {
        self.asked && !self.answered
    }

    pub fn answer(&mut self, out: &mut Vec<u8>) {
        if self.waits() {
            self.answered = true;
            out.extend_from_slice(HELLO);
        }
    }

    pub fn tell(&mut self, push: &Push, frame: &[u8], out: &mut Vec<u8>) {
        // nothing to wait for on a device that forgets its vault
        if push.topic == Topic::SignedOut {
            self.answer(out);
        }
        if self.answered && !self.done {
            out.extend_from_slice(frame);
            self.done = push.guest;
        }
    }
}

/// Handles what an app sent, from the front of `buf`. Returns bytes used; `Err` closes the socket.
pub fn receive(socket: &mut Socket, buf: &mut [u8], out: &mut Vec<u8>) -> Result<usize, ()> {
    let mut at = 0;
    loop {
        let b = &mut buf[at..];
        if b.len() < 2 {
            return Ok(at);
        }
        let (first, len) = (b[0], usize::from(b[1] & 127));
        // apps send whole, masked messages
        if first & 0x80 == 0 || b[1] & 0x80 == 0 {
            return Err(());
        }
        let (head, len) = match len {
            126 if b.len() >= 4 => (4, usize::from(u16::from_be_bytes([b[2], b[3]]))),
            126 => return Ok(at),
            127 => return Err(()),
            len => (2, len),
        };
        if len > MAX_FRAME {
            return Err(());
        }
        let end = head + 4 + len;
        if b.len() < end {
            return Ok(at);
        }
        let mask: [u8; 4] = b[head..head + 4].try_into().expect("four bytes");
        let body = &mut b[head + 4..end];
        body.iter_mut().enumerate().for_each(|(i, x)| *x ^= mask[i % 4]);
        match first & 15 {
            // SignalR's handshake
            1 | 2 if body.ends_with(b"\x1e") && body.starts_with(b"{") => socket.asked = true,
            8 => {
                out.extend(frame(8, &body[..body.len().min(2)]));
                return Err(());
            }
            9 => out.extend(frame(10, body)),
            _ => {}
        }
        at += end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_as_the_rfc_does() {
        assert_eq!(accept(b"dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    fn handshake() -> Vec<u8> {
        let mut sent = vec![0x81, 0x80 | 3, 1, 2, 3, 4];
        sent.extend(b"{}\x1e".iter().zip([1, 2, 3]).map(|(a, m)| a ^ m));
        sent
    }

    #[test]
    fn updates_start_with_the_answer() {
        let mut socket = Socket::new(Seat::User(Claims { uid: 1, dev: 2, epoch: 0, exp: 0, strong: None }));
        let mut out = Vec::new();
        let update = Push::account(1, Topic::Vault, 0, 0);
        socket.answer(&mut out);
        assert_eq!(receive(&mut socket, &mut handshake(), &mut out), Ok(9));
        socket.tell(&update, b"first", &mut out);
        assert_eq!(out, b"");
        socket.answer(&mut out);
        socket.answer(&mut out);
        socket.tell(&update, b"second", &mut out);
        assert_eq!(out, [HELLO, b"second"].concat());
    }

    #[test]
    fn a_sign_out_does_not_wait() {
        let mut socket = Socket::new(Seat::User(Claims { uid: 1, dev: 2, epoch: 0, exp: 0, strong: None }));
        let mut out = Vec::new();
        assert_eq!(receive(&mut socket, &mut handshake(), &mut out), Ok(9));
        socket.tell(&Push::account(1, Topic::SignedOut, 0, 0), b"bye", &mut out);
        assert_eq!(out, [HELLO, b"bye"].concat());
    }

    #[test]
    fn waits_for_the_rest_of_a_frame() {
        let mut out = Vec::new();
        let mut receive = |sent: &mut [u8]| {
            receive(&mut Socket::new(Seat::Guest { uid: 1, rq: 1, until: 0 }), sent, &mut out)
        };
        assert_eq!(receive(&mut [0x81]), Ok(0));
        assert_eq!(receive(&mut [0x89, 0x82, 1, 2, 3, 4, 5]), Ok(0));
        assert_eq!(receive(&mut [0x01, 0x80, 0, 0, 0, 0]), Err(()));
    }
}
