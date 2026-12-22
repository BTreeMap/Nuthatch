//! The account page and Bitwarden's SDK, built into the binary. `web/build.mjs` makes the files.

use crate::http::{Method, Reply, Request};
use crate::text::b64;
use nuthatch_core::crypto::sha256;
use std::sync::LazyLock;

struct File {
    path: &'static str,
    kind: &'static str,
    /// Brotli: every browser with passkeys reads it
    bytes: &'static [u8],
    tag: String,
}

static FILES: LazyLock<Vec<File>> = LazyLock::new(|| {
    macro_rules! file {
        ($path:literal, $name:literal, $kind:literal) => {{
            let bytes = include_bytes!(concat!("../../../web/dist/", $name, ".br"));
            File { path: $path, kind: $kind, bytes, tag: format!("\"{}\"", b64(&sha256(bytes)[..12])) }
        }};
    }
    vec![
        file!("/", "index.html", "text/html; charset=utf-8"),
        file!("/page.css", "page.css", "text/css; charset=utf-8"),
        file!("/page.js", "page.js", "text/javascript; charset=utf-8"),
        file!("/vault.js", "vault.js", "text/javascript; charset=utf-8"),
        file!("/words.txt", "words.txt", "text/plain; charset=utf-8"),
        file!("/favicon.svg", "favicon.svg", "image/svg+xml"),
        file!("/sdk.js", "sdk.js", "text/javascript; charset=utf-8"),
        file!("/sdk.wasm", "sdk.wasm", "application/wasm"),
    ]
});

/// The page holds the vault key while it is open: nothing but its own files may run or be reached.
const POLICY: &str = "content-security-policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
     style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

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
    // the page links to its files by version
    let keep = if file.path != "/" && r.query.starts_with("v=") {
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
