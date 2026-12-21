//! The account page, built into the binary.

use crate::http::{Method, Reply, Request};

/// Answers requests for the page. False: not one.
pub fn serve(r: &Request, re: &mut Reply) -> bool {
    if r.method == Method::Options {
        re.bare(
            204,
            &[
                "access-control-allow-methods: GET, POST, PUT, DELETE",
                "access-control-allow-headers: authorization, content-type, device-type, device-identifier, bitwarden-client-name, bitwarden-client-version, is-prerelease, x-request-email, x-device-identifier",
                "access-control-max-age: 86400",
            ],
        );
        return true;
    }
    false
}

/// Accepts a WebSocket.
pub fn upgrade(re: &mut Reply, accept: &str) {
    re.out.extend_from_slice(
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"
        )
        .as_bytes(),
    );
}
