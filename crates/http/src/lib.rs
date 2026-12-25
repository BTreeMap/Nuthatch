//! HTTP/1.1 and WebSocket messages as bytes, in buffers of whoever owns the socket. No I/O here.
//!
//! `request` = up to its body. `response` = written in place. `multipart` = file in a body, as it arrives.
//! `websocket` = frames after handshake.

pub mod multipart;
pub mod request;
pub mod response;
pub mod websocket;
