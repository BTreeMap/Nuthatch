//! Page and Bitwarden's SDK, in binary. `web/` makes files, `build.rs` lists them.

use crate::http::{Method, Reply, Request};
use crate::text::b64;
use nuthatch_core::crypto::hash;
use std::sync::LazyLock;

struct File {
    path: &'static str,
    kind: &'static str,
    /// Brotli: every browser with passkeys reads it
    bytes: &'static [u8],
    tag: String,
}

const BUILT: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/page.rs"));

static FILES: LazyLock<Vec<File>> = LazyLock::new(|| {
    let file = |(path, bytes): &(&'static str, &'static [u8])| File {
        path: if *path == "/index.html" { "/" } else { path },
        kind: kind(path),
        bytes,
        tag: format!("\"{}\"", b64(&hash(bytes)[..12])),
    };
    BUILT.iter().map(file).collect()
});

fn kind(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("webmanifest") => "application/manifest+json",
        _ => "application/octet-stream",
    }
}

/// The page holds the vault key while it is open: nothing but its own files may run or be reached.
const POLICY: &str = "content-security-policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
     style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Answers requests for the page. False: not one.
pub fn serve(r: &Request, re: &mut Reply) -> bool {
    if r.method == Method::Options {
        re.bare(
            204,
            &[
                "access-control-allow-methods: GET, POST, PUT, DELETE",
                "access-control-allow-headers: authorization, content-type, device-type, device-identifier, \
                 bitwarden-client-name, bitwarden-client-version, is-prerelease, x-request-email, x-device-identifier",
                "access-control-max-age: 86400",
            ],
        );
        return true;
    }
    if r.method != Method::Get || r.path.starts_with("/api/") {
        return false;
    }
    let Some(file) = FILES.iter().find(|f| f.path == r.path) else { return false };
    let tag = format!("etag: {}", file.tag);
    // name holds hash of contents
    let keep = if file.path.starts_with("/assets/") {
        "cache-control: public, max-age=31536000, immutable"
    } else {
        "cache-control: no-cache"
    };
    // a proxy may have marked the tag as weak
    if r.headers.if_none_match.strip_prefix(b"W/").unwrap_or(r.headers.if_none_match) == file.tag.as_bytes() {
        re.bare(304, &[&tag, keep]);
        return true;
    }
    re.write(
        200,
        file.kind,
        &[
            &tag,
            keep,
            "content-encoding: br",
            POLICY,
            "cross-origin-opener-policy: same-origin",
            "referrer-policy: no-referrer",
            "x-content-type-options: nosniff",
        ],
        |out| out.extend_from_slice(file.bytes),
    );
    true
}

/// Accepts a WebSocket.
pub fn upgrade(re: &mut Reply, accept: &str) {
    for part in [
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: ",
        accept,
        "\r\n\r\n",
    ] {
        re.out.extend_from_slice(part.as_bytes());
    }
}
