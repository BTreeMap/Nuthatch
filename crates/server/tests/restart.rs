//! What a killed or damaged server keeps.

mod common;

use aws_lc_rs::digest::{SHA384, digest};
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
    assert!(error.contains("is corrupt at byte"), "{error}");

    std::fs::write(s.log(), b"something else entirely").unwrap();
    assert!(s.try_boot().unwrap_err().contains("is not a Nuthatch log"));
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

/// Puts other bytes of the same length in the log, with checksums to match.
fn edit_log(s: &Server, from: &[u8], to: &[u8]) -> usize {
    let mut log = std::fs::read(s.log()).unwrap();
    let (mut at, mut edits) = (16, 0);
    while log[at..at + 48] != [0; 48] {
        let len = u64::from_le_bytes(log[at + 56..at + 64].try_into().unwrap()) as usize;
        let end = at + 64 + len;
        for i in at + 64..=end - from.len() {
            if log[i..].starts_with(from) {
                log[i..i + to.len()].copy_from_slice(to);
                edits += 1;
            }
        }
        let tag = digest(&SHA384, &log[at + 48..end]);
        log[at..at + 48].copy_from_slice(tag.as_ref());
        at = end;
    }
    std::fs::write(s.log(), log).unwrap();
    edits
}

/// Of a date as the server writes it.
fn millis(date: &str) -> u64 {
    let n = |at: std::ops::Range<usize>| date[at].parse::<u64>().unwrap();
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    // March first, so that leap days end the year
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    (((days * 24 + n(11..13)) * 60 + n(14..16)) * 60 + n(17..19)) * 1000 + n(20..23)
}

#[test]
fn the_trash_is_emptied_after_30_days() {
    const DAY: u64 = 86_400_000;
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut trash = |name: &str| {
        let path = app.call("POST", "/api/ciphers", cipher(name)).ok().json()["id"].clone();
        app.call("PUT", &format!("/api/ciphers/{}/delete", path.as_str().unwrap()), Value::Null).ok();
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    trash("2.older|x|y");
    trash("2.newer|x|y");
    app.call("POST", "/api/ciphers", cipher("2.kept|x|y")).ok();
    let sync = app.sync();
    // as they stand in the log, side by side
    let dates = |name: &str, earlier: u64| {
        let c = sync["ciphers"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
        let [created, deleted] = ["creationDate", "deletedDate"].map(|d| millis(c[d].as_str().unwrap()));
        [created.to_le_bytes(), (deleted - earlier).to_le_bytes()].concat()
    };
    s.kill();
    for (name, days) in [("2.older|x|y", 31), ("2.newer|x|y", 29)] {
        assert_eq!(edit_log(&s, &dates(name, 0), &dates(name, days * DAY)), 1);
    }
    s.boot();
    app.reconnect(&s);
    for _ in 0..2 {
        let sync = app.sync();
        let mut names: Vec<_> =
            sync["ciphers"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        names.sort_unstable();
        assert_eq!(names, ["2.kept|x|y", "2.newer|x|y"]);
        s.kill();
        s.boot();
        app.reconnect(&s);
    }
}

#[test]
fn one_server_per_directory() {
    let s = Server::start();
    let mut second = Server::start();
    second.kill();
    let own = std::mem::replace(&mut second.dir, s.dir.clone());
    let error = second.try_boot().unwrap_err();
    second.dir = own;
    assert!(error.contains("another server is using"), "{error}");
}
