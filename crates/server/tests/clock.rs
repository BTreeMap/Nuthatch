//! Everything that ends with time, just before its end and just after. Tests move server's clock, nobody waits.

mod common;

use common::*;
use serde_json::{Value, json};
use std::io::Write;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

fn start() -> (Server, Passkey, App) {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let app = App::login(&s, &key, 1);
    (s, key, app)
}

fn sync(s: &Server, app: &App) -> u16 {
    app.again(s).call("GET", "/api/sync", Value::Null).status
}

fn renew(s: &Server, app: &App) -> Answer {
    let body =
        form(&[("grant_type", "refresh_token"), ("refresh_token", &app.refresh), ("client_id", "browser")]);
    Http::new(s.port).call("POST", "/identity/connect/token", &[], &body)
}

/// After more than an hour: new token, new connection.
fn wake(s: &Server, app: &mut App) {
    app.token = renew(s, app).ok().json()["access_token"].as_str().unwrap().to_owned();
    app.reconnect(s);
}

#[test]
fn a_connection_is_closed_two_minutes_after_its_last_use() {
    let mut s = Server::start();
    let mut http = Http::new(s.port);
    for _ in 0..2 {
        http.call("GET", "/api/alive", &[], b"").ok();
        s.pass(100);
        assert!(!http.is_over());
    }
    s.pass(40);
    assert!(http.is_over());
}

/// Whoever sends a byte now and then would hold connection and memory for ever.
#[test]
fn a_request_has_five_minutes_to_arrive() {
    let mut s = Server::start();
    let mut slow = Http::new(s.port);
    slow.stream.write_all(b"GET /api/alive HTTP/1.1\r\nx: ").unwrap();
    // it has read this
    s.pass(0);
    for _ in 0..4 {
        s.pass(70);
        assert!(!slow.is_over());
        slow.stream.write_all(b"y").unwrap();
    }
    s.pass(40);
    assert!(slow.is_over());
}

#[test]
fn an_access_token_lasts_an_hour_and_its_device_renews_it() {
    let (mut s, _, mut app) = start();
    let old = app.token.clone();
    s.pass(HOUR - 30);
    assert_eq!(sync(&s, &app), 200);
    s.pass(60);
    assert_eq!(sync(&s, &app), 401);
    wake(&s, &mut app);
    assert_eq!(sync(&s, &app), 200);
    app.token = old;
    assert_eq!(sync(&s, &app), 401);
}

#[test]
fn a_session_on_the_account_page_lasts_fifteen_minutes() {
    let (mut s, key, app) = start();
    let page = App::page(&s, &key);
    s.pass(880);
    assert_eq!(sync(&s, &page), 200);
    s.pass(40);
    assert_eq!((sync(&s, &page), sync(&s, &app)), (401, 200));
}

#[test]
fn a_socket_outlives_its_token_and_stays_awake() {
    let (mut s, key, app) = start();
    let mut socket = listen(&s, &app);
    s.pass(4);
    assert_eq!(socket.hears(), b"{}\x1e");
    // apps hang up after 30 seconds of silence
    for _ in 0..3 {
        s.pass(20);
        assert_eq!(socket.frame(), Some((2, b"\x02\x91\x06".to_vec())));
    }
    s.pass(HOUR);
    assert_eq!(sync(&s, &app), 401);
    assert!(!socket.is_over());
    App::login(&s, &key, 2).call("POST", "/api/ciphers", cipher("2.a|b|c")).ok();
    assert_eq!(socket.heard().len(), 1);
}

/// App may still be opening what it got: news now would meet it half open.
#[test]
fn a_socket_is_answered_three_seconds_after_the_sync() {
    let (mut s, _, app) = start();
    s.pass(2);
    assert_eq!(sync(&s, &app), 200);
    let mut socket = listen(&s, &app);
    s.pass(2);
    assert!(socket.waits());
    s.pass(2);
    assert_eq!(socket.hears(), b"{}\x1e");
}

#[test]
fn passkey_changes_need_a_touch_in_the_last_two_minutes() {
    let (mut s, key, _) = start();
    let app = App::page(&s, &key);
    let spare = Passkey::new(key.user.clone());
    let add = |s: &Server, app: &App| {
        let mut app = app.again(s);
        let options = app.call("POST", "/api/webauthn/options", Value::Null);
        if options.status != 200 {
            return options.status;
        }
        app.call("POST", "/api/webauthn", new_passkey(&spare, &options.json()["options"])).status
    };
    s.pass(100);
    assert_eq!(add(&s, &app), 200);
    s.pass(40);
    assert_eq!(add(&s, &app), 403);
    let id = app.again(&s).get("/api/webauthn")["data"][0]["id"].as_str().unwrap().to_owned();
    let gone = app.again(&s).call("DELETE", &format!("/api/webauthn/{id}"), Value::Null);
    assert_eq!(gone.status, 403);
    assert_eq!(app.again(&s).get("/api/webauthn")["data"].as_array().unwrap().len(), 2);
}

#[test]
fn a_challenge_waits_ten_minutes_for_its_answer() {
    let (mut s, key, _) = start();
    let options = |s: &Server| {
        Http::new(s.port).call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json()
    };
    let login = |s: &Server, options: &Value| {
        let body = login_body(&key, options, &device_id(1), "2");
        Http::new(s.port).call("POST", "/identity/connect/token", &[], &body).status
    };
    let first = options(&s);
    s.pass(580);
    assert_eq!(login(&s, &first), 200);
    let second = options(&s);
    s.pass(620);
    assert_eq!(login(&s, &second), 400);

    // one for a new passkey too
    let mut app = App::page(&s, &key);
    let options = app.call("POST", "/api/webauthn/options", Value::Null).ok().json();
    s.pass(620);
    let mut app = App::page(&s, &key);
    let late = new_passkey(&Passkey::new(key.user.clone()), &options["options"]);
    assert_eq!(app.call("POST", "/api/webauthn", late).status, 400);
}

#[test]
fn a_request_to_join_waits_a_quarter_of_an_hour() {
    let (mut s, _, app) = start();
    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "k", "accessCode": "c", "type": 0});
    let ask = |s: &Server| {
        let made = Http::new(s.port).call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes());
        made.ok().json()["id"].as_str().unwrap().to_owned()
    };
    let answer = |s: &Server, id: &str| {
        let yes = json!({"key": "4.c2VhbGVk", "requestApproved": true});
        app.again(s).call("PUT", &format!("/api/auth-requests/{id}"), yes).status
    };
    let first = ask(&s);
    let mut waiting = connect(&s, &format!("anonymous-hub?Token={first}"));
    greet(&mut waiting);
    s.pass(14 * MINUTE);
    assert!(!waiting.is_over());
    assert_eq!(answer(&s, &first), 200);
    let second = ask(&s);
    let mut waiting = connect(&s, &format!("anonymous-hub?Token={second}"));
    s.pass(16 * MINUTE);
    assert!(waiting.is_over());
    assert_ne!(answer(&s, &second), 200);
    assert_eq!(app.again(&s).get("/api/auth-requests/pending")["data"], json!([]));
}

#[test]
fn an_export_code_works_for_five_to_ten_minutes() {
    let (mut s, _, app) = start();
    let verify = |s: &Server, code: &Value| {
        app.again(s).call("POST", "/api/accounts/verify-otp", json!({"OTP": code})).status
    };
    let code = app.again(&s).get("/api/accounts/code")["code"].clone();
    s.pass(4 * MINUTE + 30);
    assert_eq!(verify(&s, &code), 200);
    s.pass(6 * MINUTE);
    assert_eq!(verify(&s, &code), 400);
    assert_ne!(app.again(&s).get("/api/accounts/code")["code"], code);
}

#[test]
fn an_invitation_lasts_as_long_as_it_says() {
    let mut s = Server::start();
    let ask = |s: &Server, (invite, email): &(String, String)| {
        let body = json!({"invite": invite, "email": email}).to_string();
        Http::new(s.port).call("POST", "/api/join/options", &[], body.as_bytes())
    };
    let link = s.invite("b@example.org");
    s.pass(7 * DAY - HOUR);
    ask(&s, &link).ok();
    s.pass(2 * HOUR);
    let late = ask(&s, &link);
    assert_eq!((late.status, late.message().contains("invalid or has expired")), (403, true));
}

#[test]
fn the_trash_is_emptied_after_30_days() {
    let (mut s, _, mut app) = start();
    let mut paths = Vec::new();
    for name in ["2.first|x|y", "2.second|x|y", "2.kept|x|y"] {
        let made = app.call("POST", "/api/ciphers", cipher(name)).ok().json();
        paths.push(format!("/api/ciphers/{}/delete", made["id"].as_str().unwrap()));
    }
    let names = |app: &mut App| {
        let sync = app.sync();
        let mut names: Vec<_> =
            sync["ciphers"].as_array().unwrap().iter().map(|c| c["name"].to_string()).collect();
        names.sort_unstable();
        names
    };
    app.call("PUT", &paths[0], Value::Null).ok();
    s.pass(2 * DAY);
    wake(&s, &mut app);
    app.call("PUT", &paths[1], Value::Null).ok();
    s.pass(28 * DAY - HOUR);
    wake(&s, &mut app);
    assert_eq!(names(&mut app).len(), 3);
    s.pass(2 * HOUR);
    wake(&s, &mut app);
    for _ in 0..2 {
        assert_eq!(names(&mut app), ["\"2.kept|x|y\"", "\"2.second|x|y\""]);
        s.kill();
        s.boot();
        app.reconnect(&s);
    }
}

#[test]
fn a_file_that_never_comes_is_dropped_after_a_day_and_no_other() {
    let (mut s, _, mut app) = start();
    let item = app.call("POST", "/api/ciphers", cipher("2.a|x|y")).ok().json()["id"].clone();
    let item = format!("/api/ciphers/{}", item.as_str().unwrap());
    let announce = |app: &mut App, name: &str| {
        let about = json!({"key": null, "fileName": name, "fileSize": 5});
        app.call("POST", &format!("{item}/attachment/v2"), about).ok().json()["attachmentId"].clone()
    };
    let left = |app: &mut App| -> Vec<Value> {
        let sync = app.sync();
        let files = sync["ciphers"][0]["attachments"].as_array().cloned().unwrap_or_default();
        files.iter().map(|file| file["id"].clone()).collect()
    };
    let whole = announce(&mut app, "2.a|n|m");
    let bearer = format!("Bearer {}", app.token);
    let form = [("authorization", &*bearer), ("content-type", "multipart/form-data; boundary=x")];
    let body = b"--x\r\ncontent-disposition: form-data; name=\"data\"\r\n\r\nabcde\r\n--x--\r\n";
    app.http.call("POST", &format!("{item}/attachment/{}", whole.as_str().unwrap()), &form, body).ok();
    let old = announce(&mut app, "2.b|n|m");
    s.pass(DAY - HOUR);
    wake(&s, &mut app);
    let new = announce(&mut app, "2.c|n|m");
    assert_eq!(left(&mut app), [whole.clone(), old, new.clone()]);
    s.pass(2 * HOUR);
    wake(&s, &mut app);
    assert_eq!(left(&mut app), [whole.clone(), new]);
    s.pass(40 * DAY);
    wake(&s, &mut app);
    assert_eq!(left(&mut app), [whole]);
}
