//! WebSocket frames after handshake, server's side: RFC 6455. Messages come and go whole, in one frame each.

pub const TEXT: u8 = 1;
pub const BINARY: u8 = 2;
pub const CLOSE: u8 = 8;
pub const PING: u8 = 9;
pub const PONG: u8 = 10;

#[derive(PartialEq, Eq, Debug)]
pub struct Frame<'a> {
    pub opcode: u8,
    pub body: &'a [u8],
    /// bytes it takes in buffer
    pub len: usize,
}

/// Peer sent what this reader does not take: unmasked, in fragments, or too long. Close.
#[derive(PartialEq, Eq, Debug)]
pub struct ProtocolError;

/// First frame of `buf`, unmasked in place: read each only once. None: rest has to come.
pub fn read(buf: &mut [u8], most: usize) -> Result<Option<Frame<'_>>, ProtocolError> {
    let [first, second, ..] = *buf else { return Ok(None) };
    // whole and masked
    if first & 0x80 == 0 || second & 0x80 == 0 {
        return Err(ProtocolError);
    }
    let (head, body_len) = match second & 127 {
        126 => match buf.get(2..4) {
            Some(long) => (4, usize::from(u16::from_be_bytes([long[0], long[1]]))),
            None => return Ok(None),
        },
        127 => return Err(ProtocolError),
        short => (2, usize::from(short)),
    };
    if body_len > most {
        return Err(ProtocolError);
    }
    let len = head + 4 + body_len;
    let Some(rest) = buf.get_mut(head..len) else { return Ok(None) };
    let (mask, body) = rest.split_at_mut(4);
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok(Some(Frame { opcode: first & 15, body, len }))
}

/// `body`: 65,535 bytes at most.
pub fn write(out: &mut Vec<u8>, opcode: u8, body: &[u8]) {
    let long = u16::try_from(body.len()).expect("no message is this long").to_be_bytes();
    match body.len() {
        length @ ..126 => out.extend([0x80 | opcode, length as u8]),
        _ => out.extend([0x80 | opcode, 126, long[0], long[1]]),
    }
    out.extend_from_slice(body);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As client sends it.
    fn masked(opcode: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write(&mut out, opcode, body);
        let head = out.len() - body.len();
        out[1] |= 0x80;
        let mask = [1, 2, 3, 4];
        out.iter_mut().skip(head).enumerate().for_each(|(i, b)| *b ^= mask[i % 4]);
        out.splice(head..head, mask);
        out
    }

    #[test]
    fn what_is_written_is_read_again() {
        for length in [0, 1, 125, 126, 4096] {
            let body = vec![b'x'; length];
            let sent = masked(BINARY, &body);
            let len = sent.len();
            let mut two = [sent.clone(), sent].concat();
            assert_eq!(read(&mut two, 4096), Ok(Some(Frame { opcode: BINARY, body: &body, len })));
        }
    }

    #[test]
    fn a_frame_waits_for_its_rest() {
        for length in [3, 300] {
            let sent = masked(TEXT, &vec![b'x'; length]);
            for n in 0..sent.len() {
                assert_eq!(read(&mut sent[..n].to_vec(), 4096), Ok(None), "{n} of {}", sent.len());
            }
        }
    }

    #[test]
    fn what_no_app_sends_is_refused() {
        // part of a message, unmasked, too long, longer than 65,535
        for sent in [&[0x01, 0x80][..], &[0x81, 0x00], &[0x81, 0xfe, 0x10, 0x01], &[0x81, 0xff]] {
            assert_eq!(read(&mut sent.to_vec(), 4096), Err(ProtocolError), "{sent:?}");
        }
    }
}
