//! What a killed or damaged server keeps.

mod common;

use common::*;
use serde_json::{Value, json};
use std::os::unix::fs::FileExt;

fn sorted(mut sync: Value) -> Value {
    for list in ["ciphers", "folders"] {
        sync[list].as_array_mut().unwrap().sort_by_key(|x| x["id"].as_str().unwrap().to_owned());
    }
    sync
}

#[test]
fn everything_answered_survives_a_kill() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let folder = app.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok().json();
    for i in 0..50 {
        let mut c = cipher(&format!("2.{i}|x|y"));
        c["folderId"] = folder["id"].clone();
        let made = app.call("POST", "/api/ciphers", c).ok().json();
        if i % 3 == 0 {
            app.call("DELETE", &format!("/api/ciphers/{}", made["id"].as_str().unwrap()), Value::Null).ok();
        }
    }
    for _ in 0..3 {
        let before = sorted(app.sync());
        s.kill();
        s.boot();
        app.reconnect(&s);
        assert_eq!(sorted(app.sync()), before);
        app.call("POST", "/api/ciphers", cipher("2.more|x|y")).ok();
    }
}

#[test]
fn a_write_cut_short_is_dropped_and_the_rest_kept() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    app.call("POST", "/api/ciphers", cipher("2.kept|x|y")).ok();
    let before = sorted(app.sync());
    app.call("POST", "/api/ciphers", cipher("2.torn|x|y")).ok();
    s.kill();
    // damage the end of the last block, as if its last sector never landed
    let bytes = std::fs::read(s.log()).unwrap();
    let end = bytes.iter().rposition(|b| *b != 0).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(s.log())
        .unwrap()
        .write_all_at(&[0; 40], end as u64 - 39)
        .unwrap();
    s.boot();
    app.reconnect(&s);
    assert_eq!(sorted(app.sync()), before);
    s.kill();
    s.boot();
}

#[test]
fn damage_to_saved_data_stops_the_server() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    for i in 0..5 {
        app.call("POST", "/api/ciphers", cipher(&format!("2.{i}|x|y"))).ok();
    }
    s.kill();
    let file = std::fs::OpenOptions::new().read(true).write(true).open(s.log()).unwrap();
    let mut b = [0];
    file.read_exact_at(&mut b, 200).unwrap();
    file.write_all_at(&[b[0] ^ 1], 200).unwrap();
    let error = s.try_boot().unwrap_err();
    assert!(error.contains("is damaged at byte"), "{error}");

    std::fs::write(s.log(), b"something else entirely").unwrap();
    assert!(s.try_boot().unwrap_err().contains("is not a log this version can read"));
}

#[test]
fn the_log_is_rewritten_when_mostly_garbage() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let big = "x".repeat(200_000);
    let made = app.call("POST", "/api/ciphers", cipher(&format!("2.{big}|x|y"))).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    for _ in 0..200 {
        app.call("PUT", &format!("{path}/partial"), json!({"folderId": null, "favorite": true})).ok();
    }
    let size = std::fs::metadata(s.log()).unwrap().len();
    assert!(size < 20 << 20, "40 MB written, {size} bytes kept");
    let before = app.sync();
    s.kill();
    s.boot();
    app.reconnect(&s);
    assert_eq!(app.sync(), before);
}

#[test]
fn one_server_per_directory() {
    let s = Server::start();
    let mut second = Server::start();
    second.kill();
    let own = std::mem::replace(&mut second.dir, s.dir.clone());
    let error = second.try_boot().unwrap_err();
    second.dir = own;
    assert!(error.contains("is in use by another server"), "{error}");
}
