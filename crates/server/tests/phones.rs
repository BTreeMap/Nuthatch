//! Stand-in for Bitwarden's relay.

mod common;

use common::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ID: &str = "11111111-2222-4333-8444-555555555555";

#[derive(Clone, Copy, PartialEq)]
enum Mood {
    Fine,
    /// every call
    Refuses(u16),
    Hangs,
}

/// path, authorization, body
type Call = (String, String, String);

struct Relay {
    calls: Receiver<Call>,
    mood: Arc<Mutex<Mood>>,
    port: u16,
}

/// None: server went away.
fn serve(stream: TcpStream, mood: Mood, calls: &Sender<Call>, tokens: &Mutex<u32>) -> Option<()> {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut head = String::new();
    while reader.read_line(&mut head).ok()? > 2 {}
    let field = |name: &str| {
        let line = head.lines().find(|l| l.to_lowercase().starts_with(name)).unwrap_or_default();
        line.split_once(": ").map(|(_, v)| v.to_owned()).unwrap_or_default()
    };
    let mut body = vec![0; field("content-length:").parse().ok()?];
    reader.read_exact(&mut body).ok()?;
    let path = head.split(' ').nth(1).unwrap().to_owned();
    let token = path == "/connect/token";
    calls.send((path, field("authorization:"), String::from_utf8(body).unwrap())).ok()?;
    let (status, answer) = match mood {
        Mood::Hangs => {
            std::thread::sleep(LATE);
            return None;
        }
        Mood::Refuses(status) if status != 401 || !token => (status, String::new()),
        _ if token => {
            let mut n = tokens.lock().unwrap();
            *n += 1;
            (
                200,
                json!({"access_token": format!("token{n}"), "expires_in": 86_400, "token_type": "Bearer"})
                    .to_string(),
            )
        }
        _ => (200, String::new()),
    };
    let head =
        format!("HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", answer.len());
    (&stream).write_all((head + &answer).as_bytes()).ok()
}

impl Relay {
    fn start(mood: Mood) -> Relay {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, calls) = channel();
        let mood = Arc::new(Mutex::new(mood));
        let (now, tokens) = (mood.clone(), Arc::new(Mutex::new(0)));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (now, sender, tokens) = (*now.lock().unwrap(), sender.clone(), tokens.clone());
                std::thread::spawn(move || serve(stream.unwrap(), now, &sender, &tokens));
            }
        });
        Relay { calls, mood, port }
    }

    fn becomes(&self, mood: Mood) {
        *self.mood.lock().unwrap() = mood;
    }

    #[track_caller]
    fn next(&self) -> (String, Value) {
        let (path, by, body) = self.take();
        assert!(by.starts_with("Bearer token"), "{path} {by}");
        (path, serde_json::from_str(&body).unwrap())
    }

    #[track_caller]
    fn take(&self) -> Call {
        self.calls.recv_timeout(LATE).expect("no call came")
    }

    /// News of a vault waits five seconds at most.
    #[track_caller]
    fn quiet(&self) {
        let call = self.calls.recv_timeout(Duration::from_secs(7));
        assert!(call.is_err(), "{call:?}");
    }

    #[track_caller]
    fn asked_for_a_token(&self) {
        let (path, by, body) = self.take();
        let form = "grant_type=client_credentials&scope=api.push&client_id=installation.".to_owned()
            + ID
            + "&client_secret=a+key%2B";
        assert_eq!((&*path, &*by, body), ("/connect/token", "", form));
    }
}

fn start(mood: Mood) -> (Relay, Server, Passkey) {
    let relay = Relay::start(mood);
    let mut s = Server::start().may_say(&["phone push works"]);
    s.kill();
    let url = format!("http://127.0.0.1:{}/", relay.port);
    s.env = vec![
        ("NUTHATCH_PUSH_ID", ID.into()),
        ("NUTHATCH_PUSH_KEY", "a key+".into()),
        ("NUTHATCH_PUSH_RELAY", url.clone()),
        ("NUTHATCH_PUSH_IDENTITY", url),
    ];
    s.boot();
    let key = join(&s, "a@example.org");
    (relay, s, key)
}

/// As relay reads it (`CoreHelpers.DateFromComb`), ms.
fn date_in(name: &Value) -> u64 {
    let name = name.as_str().unwrap().replace('-', "");
    let number = |from, to| u64::from_str_radix(&name[from..to], 16).unwrap();
    (number(20, 24) - 25_567) * 86_400_000 + number(24, 32) * 10 / 3
}

fn register(app: &mut App, address: &str) -> Answer {
    let path = format!("/api/devices/identifier/{}/token", app.device);
    app.call("PUT", &path, json!({"pushToken": address}))
}

#[test]
fn a_phone_is_registered_told_and_forgotten() {
    let (relay, s, key) = start(Mood::Fine);
    relay.asked_for_a_token();
    let mut browser = App::login(&s, &key, 1);
    let made = browser.call("POST", "/api/ciphers", cipher("2.a|b|c")).ok().json();
    // browsers are not for relay
    assert_eq!(register(&mut browser, "x").status, 404);

    let mut phone = App::login_as(&s, &key, 2, "1");
    register(&mut phone, "apple's address").ok();
    let (path, body) = relay.next();
    let user = phone.get("/api/accounts/profile")["id"].clone();
    let name = body["deviceId"].clone();
    assert_eq!(path, "/push/register");
    assert_eq!(
        body,
        json!({
            "deviceId": name, "pushToken": "apple's address", "userId": user, "identifier": device_id(2), "type": 1,
            "organizationIds": [], "installationId": ID,
        })
    );
    assert_ne!(name, json!(device_id(2)));
    // relay has a place for phones of today
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    assert!(now.abs_diff(date_in(&name)) < 60_000);

    // with revision that phone will find
    let mut edit = cipher("2.d|e|f");
    edit["lastKnownRevisionDate"] = made["revisionDate"].clone();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let edited = browser.call("PUT", &path, edit).ok().json();
    let (path, body) = relay.next();
    assert_eq!(path, "/push/send");
    assert_eq!(
        (&body["userId"], &body["type"], &body["identifier"]),
        (&user, &json!(0), &json!(device_id(1)))
    );
    assert_eq!(
        body["payload"],
        json!({
            "id": made["id"], "userId": user, "organizationId": null, "collectionIds": null,
            "revisionDate": edited["revisionDate"],
        })
    );

    // own edits are no news, else next news would be of two changes
    phone.call("POST", "/api/ciphers", cipher("2.g|h|i")).ok();
    let more = browser.call("POST", "/api/ciphers", cipher("2.j|k|l")).ok().json();
    let (_, body) = relay.next();
    assert_eq!((&body["type"], &body["payload"]["id"]), (&json!(1), &more["id"]));

    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(3), "publicKey": "cHVi", "accessCode": "code", "type": 0});
    let asked =
        Http::new(s.port).call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok().json();
    let (_, body) = relay.next();
    assert_eq!((&body["type"], &body["payload"]), (&json!(15), &json!({"id": asked["id"], "userId": user})));
    // Android forgets its address when its user signs out
    phone.call("PUT", &format!("/api/devices/identifier/{}/clear-token", phone.device), Value::Null).ok();
    assert_eq!(relay.next(), ("/push/delete".into(), json!({"id": name})));
    // signs in again: same phone
    let mut phone = App::login_as(&s, &key, 2, "1");
    register(&mut phone, "a new address").ok();
    let (path, body) = relay.next();
    assert_eq!((&*path, &body["deviceId"]), ("/push/register", &name));
    // answer is news for that device alone, which asks for it itself: next call is another one
    let yes = json!({"key": "4.c2VhbGVk", "requestApproved": true});
    browser.call("PUT", &format!("/api/auth-requests/{}", asked["id"].as_str().unwrap()), yes).ok();

    browser.call("DELETE", &format!("/api/devices/{}", device_id(2)), Value::Null).ok();
    assert_eq!(relay.next(), ("/push/delete".into(), json!({"id": name})));
    browser.call("POST", "/api/ciphers", cipher("2.m|n|o")).ok();
    relay.quiet();
}

#[test]
fn a_burst_becomes_two_calls() {
    let (relay, s, key) = start(Mood::Fine);
    relay.asked_for_a_token();
    let mut browser = App::login(&s, &key, 1);
    let _phone = App::login_as(&s, &key, 2, "0");
    let start = Instant::now();
    // before first call: would be in it
    browser.call("POST", "/api/ciphers", cipher("2.first|b|c")).ok();
    assert_eq!(relay.next().1["type"], 1);
    // as many as fit well into pause
    let began = Instant::now();
    for i in 0..100 {
        browser.call("POST", "/api/ciphers", cipher(&format!("2.{i}|b|c"))).ok();
        if i > 1 && began.elapsed() > Duration::from_secs(2) {
            break;
        }
    }
    let rev = browser.get("/api/accounts/revision-date").as_u64().unwrap();
    let (_, body) = relay.next();
    assert!(start.elapsed() > Duration::from_secs(4));
    // 5 = look at everything
    assert_eq!((&body["type"], &body["identifier"]), (&json!(5), &json!(device_id(1))));
    let date = body["payload"]["date"].as_str().unwrap().to_owned();
    assert_eq!(
        date,
        browser.sync()["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["revisionDate"].as_str().unwrap())
            .max()
            .unwrap(),
        "{rev}"
    );
    relay.quiet();
}

#[test]
fn a_relay_that_is_away_costs_nothing_and_loses_nothing_that_matters() {
    for mood in [Mood::Hangs, Mood::Refuses(503)] {
        let (relay, s, key) = start(mood);
        let s = s.may_say(&["phone push does not work now"]);
        let mut browser = App::login(&s, &key, 1);
        let mut phone = App::login_as(&s, &key, 2, "0");
        register(&mut phone, "google's address").ok();
        // one that waited for relay would take five seconds or more
        let slowest = (0..200).map(|i| {
            let start = Instant::now();
            browser.call("POST", "/api/ciphers", cipher(&format!("2.{i}|b|c"))).ok();
            start.elapsed()
        });
        assert!(slowest.max() < Some(Duration::from_secs(5)));
        relay.becomes(Mood::Fine);
        let calls: Vec<_> = std::iter::repeat_with(|| relay.take())
            .filter(|(path, ..)| path != "/connect/token")
            .take(2)
            .collect();
        assert_eq!(calls[0].0, "/push/register");
        assert!(calls[0].2.contains("google's address"));
        assert_eq!(serde_json::from_str::<Value>(&calls[1].2).unwrap()["type"], 5);
    }
}

#[test]
fn a_token_that_no_longer_counts_is_replaced() {
    let (relay, s, key) = start(Mood::Fine);
    let s = s.may_say(&["phone push does not work now"]);
    relay.asked_for_a_token();
    let mut phone = App::login_as(&s, &key, 2, "0");
    relay.becomes(Mood::Refuses(401));
    register(&mut phone, "address").ok();
    assert_eq!(relay.take().1, "Bearer token1");
    relay.asked_for_a_token();
    assert_eq!(relay.take().1, "Bearer token2");
    relay.becomes(Mood::Fine);
    let (path, by, _) = relay.take();
    assert_eq!((&*path, by.starts_with("Bearer token")), ("/push/register", true));
}

#[test]
fn without_an_installation_id_phones_are_told_to_ask_again() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut phone = App::login_as(&s, &key, 2, "0");
    assert_eq!(register(&mut phone, "address").status, 404);
    let clear = format!("/api/devices/identifier/{}/clear-token", phone.device);
    phone.call("PUT", &clear, Value::Null).ok();
    s.kill();
    for (id, key, relay, why) in [
        (ID, "", "", "NUTHATCH_PUSH_KEY is not set"),
        ("", "key", "", "NUTHATCH_PUSH_ID is not set"),
        ("me", "key", "", "NUTHATCH_PUSH_ID must be"),
        (ID, "key", "http://example.org", "NUTHATCH_PUSH_RELAY must be an https URL"),
    ] {
        s.env = vec![
            ("NUTHATCH_PUSH_ID", id.into()),
            ("NUTHATCH_PUSH_KEY", key.into()),
            ("NUTHATCH_PUSH_RELAY", relay.into()),
        ];
        assert!(s.try_boot().unwrap_err().contains(why), "{why}");
    }
}
