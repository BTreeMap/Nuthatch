//! What browsers, proxies and apps may use of HTTP beyond one request after the other.

mod common;

use common::*;
use serde_json::Value;
use std::collections::VecDeque;
use std::io::Write;
use std::path::Path;
use std::process::Command;

fn etag(answer: &Answer) -> String {
    answer.head.lines().find_map(|l| l.strip_prefix("etag: ")).unwrap().to_owned()
}

/// Every file of the page, once whole and then only asked about.
#[test]
fn browsers_keep_the_page() {
    let s = Server::start();
    let mut http = Http::new(s.port);
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../frontend/dist");
    let mut folders = VecDeque::from([dist.clone()]);
    let mut seen = 0;
    while let Some(folder) = folders.pop_front() {
        for file in std::fs::read_dir(folder).unwrap().map(|file| file.unwrap().path()) {
            if file.is_dir() {
                folders.push_back(file);
                continue;
            }
            // build leaves both forms, server has this one
            let name = file.strip_prefix(&dist).unwrap().to_str().unwrap();
            let Some(name) = name.strip_suffix(".br") else { continue };
            let path = if name == "index.html" { "/".to_owned() } else { format!("/{name}") };
            let kind = match name.rsplit('.').next().unwrap() {
                "html" => "text/html; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "js" => "text/javascript; charset=utf-8",
                "wasm" => "application/wasm",
                "svg" => "image/svg+xml",
                "png" => "image/png",
                "ico" => "image/x-icon",
                "webmanifest" => "application/manifest+json",
                _ => "text/plain; charset=utf-8",
            };
            let keep =
                if name.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
            let whole = http.call("GET", &path, &[], b"").ok();
            assert!(whole.body == std::fs::read(&file).unwrap(), "{path}");
            for line in [
                format!("content-type: {kind}"),
                format!("cache-control: {keep}"),
                "content-encoding: br".into(),
            ] {
                assert!(whole.head.contains(&format!("\r\n{line}\r\n")), "{path}: {}", whole.head);
            }
            let tag = etag(&whole);
            // proxy that changes encoding marks tag as weak
            for known in [tag.clone(), format!("W/{tag}")] {
                let same = http.call("GET", &path, &[("if-none-match", &known)], b"");
                assert_eq!((same.status, same.body.len(), etag(&same)), (304, 0, tag.clone()), "{path}");
                assert!(same.head.contains(&format!("\r\ncache-control: {keep}\r\n")), "{path}");
            }
            let other = http.call("GET", &path, &[("if-none-match", "\"another\"")], b"").ok();
            assert!(other.body == whole.body, "{path}");
            seen += 1;
        }
    }
    assert!(seen > 5);
}

/// Old clients, and whoever asks for head only: body sent anyway would look like next answer.
#[test]
fn a_connection_ends_when_the_request_says_so() {
    let s = Server::start();
    for (request, ends) in [
        ("GET /api/config HTTP/1.1\r\n\r\n", false),
        ("GET /api/config HTTP/1.1\r\nConnection: Close\r\n\r\n", true),
        ("GET /api/config HTTP/1.0\r\n\r\n", true),
        ("HEAD /api/config HTTP/1.1\r\n\r\n", true),
    ] {
        let mut http = Http::new(s.port);
        http.stream.write_all(request.as_bytes()).unwrap();
        let answer = http.read().unwrap().ok();
        assert_eq!(answer.head.contains("\r\nconnection: close\r\n"), ends, "{request}");
        // second request shows it: end may take a moment
        http.stream.write_all(b"GET /api/alive HTTP/1.1\r\n\r\n").ok();
        assert_eq!(http.read().is_err(), ends, "{request}");
    }
}

/// Sender waits for this answer before it sends a body, some only for a second, some for good.
#[test]
fn a_sender_may_ask_before_it_sends_a_body() {
    let s = Server::start();
    let mut app = App::login(&s, &join(&s, "a@example.org"), 1);
    let bearer = format!("authorization: Bearer {}", app.token);
    let ask = |app: &mut App, path: &str, kind: &str, length: usize| {
        let head = format!(
            "POST {path} HTTP/1.1\r\n{bearer}\r\ncontent-type: {kind}\r\nexpect: 100-continue\r\ncontent-length: {length}\r\n\r\n"
        );
        app.http.stream.write_all(head.as_bytes()).unwrap();
        app.http.read().unwrap()
    };
    // 300 KB are more than server takes from anyone, 3 KB are not
    for size in [3_000, 300_000] {
        let body = cipher(&"n".repeat(size)).to_string();
        assert_eq!(ask(&mut app, "/api/ciphers", "application/json", body.len()).status, 100);
        app.http.stream.write_all(body.as_bytes()).unwrap();
        assert_eq!(app.http.read().unwrap().ok().json()["data"], blob(&"n".repeat(size)));
    }

    let item = app.sync()["ciphers"][0]["id"].as_str().unwrap().to_owned();
    let about = serde_json::json!({"key": null, "fileName": "2.f|n|m", "fileSize": 5});
    let file = app.call("POST", &format!("/api/ciphers/{item}/attachment/v2"), about).ok().json();
    let path = format!("/api/ciphers/{item}/attachment/{}", file["attachmentId"].as_str().unwrap());
    let body = "--x\r\ncontent-disposition: form-data; name=\"data\"\r\n\r\nabcde\r\n--x--\r\n";
    assert_eq!(ask(&mut app, &path, "multipart/form-data; boundary=x", body.len()).status, 100);
    app.http.stream.write_all(body.as_bytes()).unwrap();
    app.http.read().unwrap().ok();
    assert_eq!(app.get(&path)["size"], "5");

    // nobody sends for nothing: refusal comes instead, and end of connection
    let mut guest = App { token: "none".into(), ..app.again(&s) };
    let bearer = "authorization: Bearer none";
    let head = format!(
        "POST {path} HTTP/1.1\r\n{bearer}\r\ncontent-type: multipart/form-data; boundary=x\r\nexpect: 100-continue\r\ncontent-length: 90\r\n\r\n"
    );
    guest.http.stream.write_all(head.as_bytes()).unwrap();
    assert_eq!(guest.http.read().unwrap().status, 503);
    assert!(guest.http.fill().is_err());
}

/// More connections than descriptors: the rest wait in the kernel, and come in as others go.
#[test]
fn connections_wait_while_descriptors_are_out() {
    let s = Server::start();
    let limit = ["--pid", &s.pid().to_string(), "--nofile=32:32"].map(str::to_owned);
    assert!(Command::new("prlimit").args(limit).status().unwrap().success());
    let mut waiting: VecDeque<_> = (0..64).map(|_| Http::new(s.port)).collect();
    for http in &mut waiting {
        http.send("GET", "/api/alive", &[], b"").unwrap();
    }
    // in the order they came
    while let Some(mut http) = waiting.pop_front() {
        assert_eq!(http.read().unwrap().status, 200);
    }
    let mut http = Http::new(s.port);
    assert_ne!(http.call("GET", "/api/config", &[], b"").ok().json(), Value::Null);
}
