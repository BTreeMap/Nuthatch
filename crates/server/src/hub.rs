//! SignalR over WebSocket: its handshake, its MessagePack messages, and who hears what.

use crate::text::{b64_standard, uuid_text};
use nuthatch_core::crypto::sha1;
use nuthatch_core::state::Claims;
use nuthatch_http::response::Response;
use nuthatch_http::websocket::{self, Frame};

/// Apps' numbers.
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

pub enum Seat {
    User(Claims),
    /// waits for this user to approve this request, until then
    Guest {
        uid: u128,
        rq: u128,
        until: u64,
    },
}

pub struct Push {
    pub uid: u128,
    /// to device waiting on `id`, not to user's devices
    pub guest: bool,
    /// to this device only
    pub only: Option<u128>,
    pub topic: Topic,
    pub id: u128,
    /// device that caused it: skips its own echo
    pub by: Option<u128>,
    pub at: u64,
    /// phones hear too
    pub phones: bool,
}

impl Push {
    pub fn vault(c: &Claims, topic: Topic, id: u128, at: u64) -> Push {
        Push { uid: c.uid, guest: false, only: None, topic, id, by: c.device(), at, phones: false }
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
            Seat::User(c) => {
                !self.guest && c.uid == self.uid && (self.only.is_none() || self.only == c.device())
            }
            Seat::Guest { rq, .. } => self.guest && *rq == self.id,
        }
    }

    /// SignalR invocation in one frame: `[1, {}, nil, target, [{ContextId, Type, Payload}]]`.
    pub fn frame(&self) -> Vec<u8> {
        let mut m = vec![0x95, 0x01, 0x80, 0xc0];
        // app's spelling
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

/// 64-bit form.
fn time(m: &mut Vec<u8>, ms: u64) {
    m.extend([0xd7, 0xff]);
    m.extend((((ms % 1000 * 1_000_000) << 34) | (ms / 1000)).to_be_bytes());
}

/// Length in front of each message, seven bits per byte.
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

fn binary(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    websocket::write(&mut out, websocket::BINARY, body);
    out
}

/// SignalR's own. Apps hang up after half a minute without.
pub fn ping() -> Vec<u8> {
    binary(&[0x02, 0x91, 0x06])
}

fn accept(key: &[u8]) -> String {
    b64_standard(&sha1(&[key, b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"].concat()))
}

pub fn upgrade(out: &mut Vec<u8>, key: &[u8]) {
    Response::new(out, 101)
        .field(&["upgrade: websocket"])
        .field(&["connection: upgrade"])
        .field(&["sec-websocket-accept: ", &accept(key)])
        .bare();
}

/// Apps have no reason to send more.
const MAX_FRAME: usize = 4096;

/// Answer to SignalR's handshake.
const HELLO: &[u8] = b"\x82\x03{}\x1e";

/// App hears once its handshake is answered. Signed-in device then syncs.
/// Waiting one does not, so it is told if its request is approved already.
pub struct Socket {
    pub seat: Seat,
    asked: bool,
    answered: bool,
    /// waiting device has heard all
    done: bool,
}

impl Socket {
    pub fn new(seat: Seat) -> Socket {
        Socket { seat, asked: false, answered: false, done: false }
    }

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
        // device that forgets its vault has nothing to wait for
        if push.topic == Topic::SignedOut {
            self.answer(out);
        }
        if self.answered && !self.done {
            out.extend_from_slice(frame);
            self.done = push.guest;
        }
    }
}

/// From front of `buf`. Returns bytes used. None: close.
pub fn receive(socket: &mut Socket, buf: &mut [u8], out: &mut Vec<u8>) -> Option<usize> {
    let mut at = 0;
    while let Some(Frame { opcode, body, len }) = websocket::read(&mut buf[at..], MAX_FRAME).ok()? {
        at += len;
        match opcode {
            // SignalR's handshake
            websocket::TEXT | websocket::BINARY if body.ends_with(b"\x1e") && body.starts_with(b"{") => {
                socket.asked = true
            }
            websocket::CLOSE => {
                websocket::write(out, websocket::CLOSE, &body[..body.len().min(2)]);
                return None;
            }
            websocket::PING => websocket::write(out, websocket::PONG, body),
            _ => {}
        }
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuthatch_core::state::Client;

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
        let mut socket =
            Socket::new(Seat::User(Claims { uid: 1, epoch: 0, exp: 0, client: Client::App { dev: 2 } }));
        let mut out = Vec::new();
        let update = Push::account(1, Topic::Vault, 0, 0);
        socket.answer(&mut out);
        assert_eq!(receive(&mut socket, &mut handshake(), &mut out), Some(9));
        socket.tell(&update, b"first", &mut out);
        assert_eq!(out, b"");
        socket.answer(&mut out);
        socket.answer(&mut out);
        socket.tell(&update, b"second", &mut out);
        assert_eq!(out, [HELLO, b"second"].concat());
    }

    #[test]
    fn a_sign_out_does_not_wait() {
        let mut socket =
            Socket::new(Seat::User(Claims { uid: 1, epoch: 0, exp: 0, client: Client::App { dev: 2 } }));
        let mut out = Vec::new();
        assert_eq!(receive(&mut socket, &mut handshake(), &mut out), Some(9));
        socket.tell(&Push::account(1, Topic::SignedOut, 0, 0), b"bye", &mut out);
        assert_eq!(out, [HELLO, b"bye"].concat());
    }
}
