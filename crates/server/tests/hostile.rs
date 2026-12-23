//! Requests no app would send. A panic ends the process, so none may cause one, nor touch another user's vault.
//!
//! `HOSTILE_SECONDS` sets how long to try, `HOSTILE_SEED` repeats a run.

mod common;

use common::*;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// xorshift64*
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % sides.max(1)
    }
}

const PIECES: [&[u8]; 24] = [
    b"\0",
    b"\r\n",
    b"\r\n\r\n",
    b"\"",
    b"\\",
    b"\\u0000",
    b"\\ud800",
    b"{",
    b"}",
    b"[",
    b"]",
    b"null",
    b"-1",
    b"0",
    b"18446744073709551616",
    b"1e999",
    b"\xff\xfe",
    b"\xf0\x9f\x90\xa6",
    b"%00",
    b"%",
    b"/",
    b"..",
    b"?",
    b"9999-99-99T99:99:99.999Z",
];

fn mutate(d: &mut Dice, mut b: Vec<u8>, other: &[u8]) -> Vec<u8> {
    for _ in 0..=d.roll(4) {
        let at = d.roll(b.len() + 1);
        let to = (at + d.roll(24)).min(b.len());
        match d.roll(9) {
            0 if at < b.len() => b[at] ^= 1 << d.roll(8),
            1 if at < b.len() => b[at] = d.roll(256) as u8,
            2 => drop(b.drain(at..to)),
            3 => drop(b.splice(at..at, PIECES[d.roll(PIECES.len())].iter().copied())),
            4 => drop(b.splice(at..to, PIECES[d.roll(PIECES.len())].iter().copied())),
            5 => b.truncate(at),
            6 => {
                let from = d.roll(other.len());
                let end = (from + d.roll(200)).min(other.len());
                drop(b.splice(at..to, other[from..end].iter().copied()));
            }
            7 => {
                let piece = b[at..to].to_vec();
                (0..d.roll(6)).for_each(|_| drop(b.splice(at..at, piece.iter().copied())));
            }
            _ => drop(b.splice(at..at, PIECES[d.roll(PIECES.len())].repeat(1 << d.roll(12)))),
        }
    }
    b
}

fn odd(d: &mut Dice) -> Value {
    match d.roll(16) {
        0 => Value::Null,
        1 => json!(true),
        2 => json!(-1),
        3 => json!(u64::MAX),
        4 => json!(1e300),
        5 => json!(""),
        6 => json!("\0\u{1f426}\"\\"),
        7 => json!("x".repeat(1 << d.roll(16))),
        8 => json!([]),
        9 => json!({}),
        10 => (0..100).fold(json!(1), |v, _| json!([v])),
        11 => json!("00000000-0000-0000-0000-000000000000"),
        12 => json!("ffffffff-ffff-ffff-ffff-ffffffffffff"),
        13 => json!("1970-01-01T00:00:00.000Z"),
        14 => json!("9999-12-31T23:59:59.9999999Z"),
        _ => json!(d.roll(1 << 20)),
    }
}

/// Puts something odd somewhere in a value.
fn twist(d: &mut Dice, v: &mut Value) {
    let deeper = d.roll(6) > 0;
    match v {
        Value::Object(o) if deeper && !o.is_empty() => {
            let at = d.roll(o.len());
            match d.roll(6) {
                0 => {
                    let name = o.keys().nth(at).unwrap().clone();
                    o.remove(&name);
                }
                1 => {
                    o.insert("x".repeat(d.roll(40)), odd(d));
                }
                _ => twist(d, o.values_mut().nth(at).unwrap()),
            }
        }
        Value::Array(a) if deeper && !a.is_empty() => {
            let at = d.roll(a.len());
            twist(d, &mut a[at]);
        }
        _ => *v = odd(d),
    }
}

fn twisted(d: &mut Dice, body: &[u8]) -> Vec<u8> {
    let Ok(mut v) = serde_json::from_slice(body) else { return body.to_vec() };
    (0..=d.roll(3)).for_each(|_| twist(d, &mut v));
    v.to_string().into_bytes()
}

fn request(method: &str, path: &str, token: &str, body: &[u8]) -> Vec<u8> {
    let kind = if body.starts_with(b"--") { "multipart/form-data; boundary=x" } else { "application/json" };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: vault.example.org\r\nauthorization: Bearer {token}\r\ndevice-type: 2\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

#[test]
fn hostile_requests_change_nothing_and_stop_nothing() {
    let seconds = std::env::var("HOSTILE_SECONDS").map_or(5, |s| s.parse().unwrap());
    let seed: u64 = std::env::var("HOSTILE_SEED").map_or(std::process::id().into(), |s| s.parse().unwrap());
    println!("HOSTILE_SEED={seed}");
    let mut s = Server::start().may_say(&["phone push does not work now"]);
    // with phones to tell, through a relay that is never there
    s.kill();
    s.env = vec![
        ("NUTHATCH_PUSH_ID", device_id(1)),
        ("NUTHATCH_PUSH_KEY", "key".into()),
        ("NUTHATCH_PUSH_RELAY", "http://127.0.0.1:1".into()),
        ("NUTHATCH_PUSH_IDENTITY", "http://127.0.0.1:1".into()),
    ];
    s.boot();

    // someone else, whose vault has to stay as it is
    let theirs = join(&s, "b@example.org");
    let mut b = App::login(&s, &theirs, 1);
    for i in 0..20 {
        b.call("POST", "/api/ciphers", cipher(&format!("2.{i}|x|y"))).ok();
    }
    let theirs_too = b.sync()["ciphers"][3]["id"].as_str().unwrap().to_owned();
    let about = json!({"key": "2.k|e|y", "fileName": "2.f|n|m", "fileSize": 5});
    let file = |data: &str| {
        format!("--x\r\ncontent-disposition: form-data; name=\"data\"\r\n\r\n{data}\r\n--x--\r\n")
            .into_bytes()
    };
    let attach = |app: &mut App, item: &str, data: Option<&str>| {
        let path = format!("/api/ciphers/{item}/attachment/");
        let made = app.call("POST", &format!("{path}v2"), about.clone()).ok().json();
        let path = path + made["attachmentId"].as_str().unwrap();
        if let Some(data) = data {
            app.http.stream.write_all(&request("POST", &path, &app.token, &file(data))).unwrap();
            app.http.read().unwrap().ok();
        }
        path
    };
    let kept = attach(&mut b, &theirs_too, Some("theirs"));
    let vault = b.sync();

    let key = join(&s, "a@example.org");
    let mut a = App::login(&s, &key, 1);
    let item =
        a.call("POST", "/api/ciphers", cipher("2.a|b|c")).ok().json()["id"].as_str().unwrap().to_owned();
    let (sent, awaited) = (attach(&mut a, &item, Some("mine")), attach(&mut a, &item, None));
    let link = a.get(&sent)["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap().to_owned();
    let folder = a.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok().json()["id"].clone();
    let folder = folder.as_str().unwrap();
    let mut http = Http::new(s.port);
    let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
    let new = a.call("POST", "/api/webauthn/options", Value::Null).ok().json();
    let fresh = Passkey::new(key.user.clone());
    let (invite, _) = s.invite("c@example.org");
    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(7), "publicKey": "k", "accessCode": "c", "type": 0});
    let ids = json!({"ids": [item, b.sync()["ciphers"][0]["id"]], "folderId": folder});
    let import = json!({"ciphers": [cipher("2.a|b|c")], "folders": [{"name": "2.f|o|l"}], "folderRelationships": [{"key": 0, "value": 0}]});
    let refresh =
        form(&[("grant_type", "refresh_token"), ("client_id", "browser"), ("refresh_token", &a.refresh)]);
    let text = |v: Value| v.to_string().into_bytes();
    let c = |rest: &str| format!("/api/ciphers/{item}{rest}");
    let corpus: Vec<(&str, String, Vec<u8>)> = vec![
        ("GET", "/api/config".into(), vec![]),
        ("GET", "/api/sync?excludeDomains=true".into(), vec![]),
        ("GET", "/api/accounts/revision-date".into(), vec![]),
        ("GET", "/api/accounts/profile".into(), vec![]),
        ("PUT", "/api/accounts/profile".into(), text(json!({"name": "A", "avatarColor": "#fff"}))),
        ("PUT", "/api/accounts/avatar".into(), text(json!({"avatarColor": "#fff"}))),
        ("POST", "/api/accounts/verify-otp".into(), text(json!({"OTP": "123456"}))),
        ("GET", "/api/devices".into(), vec![]),
        ("GET", format!("/api/devices/identifier/{}", device_id(1)), vec![]),
        ("DELETE", format!("/api/devices/{}", device_id(3)), vec![]),
        ("POST", "/api/ciphers".into(), text(cipher("2.a|b|c"))),
        (
            "POST",
            "/api/ciphers/create".into(),
            text(json!({"cipher": cipher("2.a|b|c"), "collectionIds": []})),
        ),
        ("POST", "/api/ciphers/import".into(), text(import)),
        ("GET", c("/details"), vec![]),
        ("PUT", c(""), text(cipher("2.a|b|c"))),
        ("PUT", c("/partial"), text(json!({"folderId": folder, "favorite": true}))),
        ("PUT", c("/delete"), vec![]),
        ("PUT", c("/restore"), vec![]),
        ("POST", c("/attachment/v2"), text(about.clone())),
        ("POST", awaited.clone(), file("some\r\n--more")),
        ("POST", kept.clone(), file("not theirs")),
        ("GET", kept.clone(), vec![]),
        ("DELETE", kept.clone(), vec![]),
        ("GET", sent, vec![]),
        ("DELETE", awaited, vec![]),
        ("GET", link, vec![]),
        ("GET", "/icons/github.com/icon.png".into(), vec![]),
        ("PUT", format!("/api/devices/identifier/{}/token", device_id(1)), text(json!({"pushToken": "x"}))),
        ("PUT", "/api/ciphers/move".into(), text(ids.clone())),
        ("PUT", "/api/ciphers/archive".into(), text(ids.clone())),
        ("PUT", "/api/ciphers/restore".into(), text(ids.clone())),
        ("DELETE", "/api/ciphers".into(), text(ids)),
        ("PUT", format!("/api/folders/{folder}"), text(json!({"name": "2.f|o|l"}))),
        ("POST", "/api/webauthn".into(), text(new_passkey(&fresh, &new["options"]))),
        ("GET", "/api/webauthn".into(), vec![]),
        ("POST", "/api/auth-requests/".into(), text(knock)),
        ("GET", "/api/auth-requests/pending".into(), vec![]),
        (
            "PUT",
            format!("/api/auth-requests/{}", device_id(9)),
            text(json!({"key": "k", "requestApproved": true})),
        ),
        ("GET", format!("/api/auth-requests/{}/response?code=c", device_id(9)), vec![]),
        ("POST", "/api/join/options".into(), text(json!({"invite": invite, "email": "c@example.org"}))),
        (
            "POST",
            "/api/join".into(),
            text(
                json!({"invite": invite, "email": "c@example.org", "keys": keys(), "passkey": new_passkey(&fresh, &new["options"])}),
            ),
        ),
        ("POST", "/identity/connect/token".into(), refresh),
        ("POST", "/identity/connect/token".into(), login_body(&key, &options, &device_id(2), "2")),
        ("GET", format!("/notifications/hub?access_token={}", a.token), vec![]),
        ("GET", format!("/notifications/anonymous-hub?Token={}", device_id(9)), vec![]),
        ("GET", "/sdk.js?v=1".into(), vec![]),
    ];

    // of two sign-ins at once with one passkey, the older challenge is refused
    let hand = Mutex::new(key);
    let end = Instant::now() + Duration::from_secs(seconds);
    let (sent, taken) = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..2)
            .map(|n| {
                let (corpus, key, s) = (&corpus, &hand, &s);
                scope.spawn(move || {
                    let mut d = Dice((seed + n) | 1 << 40);
                    let (mut sent, mut taken) = (0, 0);
                    let mut token = String::new();
                    // on a slow machine for longer, until enough got past the door
                    while Instant::now() < end || taken < 100 {
                        assert!(Instant::now() < end + LATE, "of {sent} requests only {taken} were taken");
                        // some of these sign the account out
                        if sent % 100 == 0 {
                            token = App::login(s, &key.lock().unwrap(), 100 + n as u32).token;
                        }
                        let pick = |d: &mut Dice| &corpus[d.roll(corpus.len())];
                        let ((method, path, body), other) = (pick(&mut d), pick(&mut d));
                        let token = if d.roll(5) == 0 { "" } else { &token };
                        // the body, the path, or whatever the wire can hold
                        let bytes = match d.roll(6) {
                            3..6 => request(method, path, token, &twisted(&mut d, body)),
                            0 => request(method, path, token, &mutate(&mut d, body.clone(), &other.2)),
                            1 => {
                                let path = mutate(&mut d, path.clone().into_bytes(), other.1.as_bytes());
                                [method.as_bytes(), b" ", &path, &request("", "", token, body)[2..]].concat()
                            }
                            _ => {
                                let other = request(other.0, &other.1, token, &other.2);
                                mutate(&mut d, request(method, path, token, body), &other)
                            }
                        };
                        let mut c = TcpStream::connect(("127.0.0.1", s.port)).expect("the server is there");
                        // some never end; the next request makes the server hang up after the others
                        c.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
                        let bytes =
                            [&bytes, &b"GET /alive HTTP/1.1\r\nconnection: close\r\n\r\n"[..]].concat();
                        // it may hang up halfway
                        let _ = c.write_all(&bytes);
                        let mut answer = Vec::new();
                        let _ = c.read_to_end(&mut answer);
                        sent += 1;
                        taken += u64::from(answer.starts_with(b"HTTP/1.1 200"));
                    }
                    (sent, taken)
                })
            })
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    });
    println!("{sent} requests, {taken} taken");
    // whatever it stored, the account they came from can still be used
    let sync = App::login(&s, &hand.lock().unwrap(), 200).call("GET", "/api/sync", Value::Null).ok();
    // half a surrogate pair is valid JSON, but not a `Value`
    serde_json::from_slice::<&serde_json::value::RawValue>(&sync.body).expect("the answer is JSON");
    b.reconnect(&s);
    assert_eq!(b.sync(), vault);
    let link = b.get(&kept)["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap().to_owned();
    assert_eq!(b.http.call("GET", &link, &[], b"").ok().body, b"theirs");
    s.kill();
    s.boot();
    b.reconnect(&s);
    let ids = |v: &Value| {
        let mut ids: Vec<_> = v["ciphers"].as_array().unwrap().iter().map(|c| c["id"].to_string()).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(ids(&b.sync()), ids(&vault));
}
