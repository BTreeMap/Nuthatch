//! What a killed or damaged server keeps.

mod common;

use aws_lc_rs::digest::{SHA384, digest};
use common::*;
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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

/// Eight apps write as fast as they can until `end` stops the server; then everything answered must be there.
fn end_while_writing(end: fn(&mut Server)) {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    for round in 0..3 {
        let apps: Vec<_> = (0..8).map(|n| App::login(&s, &key, 10 + n)).collect();
        let answered = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for (n, mut app) in apps.into_iter().enumerate() {
                let answered = &answered;
                scope.spawn(move || {
                    for i in 0.. {
                        let name = format!("2.{round} {n} {i}|x|y");
                        match app.try_call("POST", "/api/ciphers", cipher(&name)) {
                            Ok(a) => assert_eq!(a.status, 200),
                            Err(_) => break,
                        }
                        answered.lock().unwrap().push(name);
                    }
                });
            }
            // however slow the disk is
            let late = Instant::now() + Duration::from_secs(60);
            while answered.lock().unwrap().len() < 100 && Instant::now() < late {
                std::thread::sleep(Duration::from_millis(1));
            }
            end(&mut s);
        });
        s.boot();
        app.reconnect(&s);
        let sync = app.sync();
        let kept: std::collections::HashSet<_> =
            sync["ciphers"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        let answered = answered.into_inner().unwrap();
        assert!(answered.len() >= 100, "only {} answers", answered.len());
        assert!(answered.iter().all(|name| kept.contains(name.as_str())));
    }
}

#[test]
fn everything_answered_survives_a_kill_while_writing() {
    end_while_writing(Server::kill);
}

#[test]
fn everything_answered_survives_the_loss_of_the_database() {
    end_while_writing(|s| {
        s.sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'nuthatch' AND pid <> pg_backend_pid()");
        // which of its two connections it misses first is chance
        assert!(s.ended().contains("cannot"));
    });
}

#[test]
fn a_second_server_takes_over_when_the_first_stops() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut second = s.spawn();
    let line = second.line();
    assert!(line.contains("waiting for it to stop"), "{line}");
    // had it read the log before the first stops, it would miss these
    for i in 0..20 {
        app.call("POST", "/api/ciphers", cipher(&format!("2.{i}|x|y"))).ok();
    }
    let before = sorted(app.sync());
    s.kill();
    s.adopt(second).unwrap();
    app.reconnect(&s);
    assert_eq!(sorted(app.sync()), before);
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
    let mut fails = |change: &str, undo: &str, says: &str| {
        s.sql(change);
        let error = s.try_boot().unwrap_err();
        assert!(error.contains(says), "{error}");
        s.sql(undo);
    };
    fails(
        "UPDATE nuthatch_log SET block = set_bit(block, 800, 1 - get_bit(block, 800)) WHERE at = 16",
        "UPDATE nuthatch_log SET block = set_bit(block, 800, 1 - get_bit(block, 800)) WHERE at = 16",
        "is damaged at offset 16.",
    );
    fails(
        "WITH gone AS (DELETE FROM nuthatch_log WHERE at = (SELECT at FROM nuthatch_log ORDER BY at OFFSET 3 LIMIT 1) RETURNING *) SELECT * INTO gone FROM gone",
        "INSERT INTO nuthatch_log SELECT * FROM gone",
        "is damaged at offset",
    );
    fails(
        "UPDATE nuthatch_log SET block = 'something else' WHERE at = 0",
        "UPDATE nuthatch_log SET block = 'NUTHATCH log 1' || '\\x0a00'::bytea WHERE at = 0",
        "has an unknown version",
    );
    s.boot();
    app.reconnect(&s);
    assert_eq!(app.sync()["ciphers"].as_array().unwrap().len(), 5);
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
    let size = &s.sql("SELECT sum(length(block))::bigint FROM nuthatch_log")[0][0];
    let size = i64::from_be_bytes(size[..].try_into().unwrap());
    assert!(size < 20 << 20, "40 MB written, {size} bytes kept");
    let before = app.sync();
    s.kill();
    s.boot();
    app.reconnect(&s);
    assert_eq!(app.sync(), before);
}

#[test]
fn a_dump_is_whole_whatever_the_server_does_meanwhile() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let big = "x".repeat(200_000);
    let made = app.call("POST", "/api/ciphers", cipher(&format!("2.{big}|x|y"))).ok().json();
    let before = app.sync();
    // what pg_dump does: one snapshot, then the rows
    let mut dump = database(&s.database);
    dump.rows("BEGIN ISOLATION LEVEL REPEATABLE READ").unwrap();
    let count = |rows: Vec<Vec<bytes::Bytes>>| i64::from_be_bytes(rows[0][0][..].try_into().unwrap());
    let rows = count(dump.rows("SELECT count(*) FROM nuthatch_log").unwrap());
    let path = format!("/api/ciphers/{}/partial", made["id"].as_str().unwrap());
    let mut most = 0;
    for _ in 0..60 {
        app.call("PUT", &path, json!({"folderId": null, "favorite": true})).ok();
        let now = count(s.sql("SELECT count(*) FROM nuthatch_log"));
        if now < most {
            most = 0;
            break;
        }
        most = now;
    }
    assert_eq!(most, 0, "the log was rewritten");
    let dumped = dump.rows("SELECT at, block FROM nuthatch_log").unwrap();
    assert_eq!(dumped.len() as i64, rows);

    s.kill();
    let mut db = database(&s.database);
    db.rows("DELETE FROM nuthatch_log").unwrap();
    db.prepare("put", "INSERT INTO nuthatch_log VALUES ($1, $2)").unwrap();
    for row in dumped {
        db.bind("put", &[&[&row[0]], &[&row[1]]]).unwrap();
    }
    db.sync().unwrap();
    db.finish().unwrap();
    s.boot();
    app.reconnect(&s);
    assert_eq!(app.sync(), before);
}

/// Puts other bytes of the same length in the log, with checksums to match.
fn edit_log(s: &Server, from: &[u8], to: &[u8]) -> usize {
    let mut db = database(&s.database);
    db.prepare("put", "UPDATE nuthatch_log SET block = $2 WHERE at = $1").unwrap();
    let mut edits = 0;
    for row in db.rows("SELECT at, block FROM nuthatch_log WHERE at > 0").unwrap() {
        let mut block = row[1].to_vec();
        while let Some(i) = block.windows(from.len()).position(|w| w == from) {
            block[i..i + to.len()].copy_from_slice(to);
            edits += 1;
        }
        let tag = digest(&SHA384, &block[48..]);
        block[..48].copy_from_slice(tag.as_ref());
        db.bind("put", &[&[&row[0]], &[&block]]).unwrap();
        db.sync().unwrap();
        db.finish().unwrap();
    }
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
fn a_file_that_never_comes_is_dropped_after_a_day() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let item = app.call("POST", "/api/ciphers", cipher("2.a|x|y")).ok().json()["id"].clone();
    let item = format!("/api/ciphers/{}", item.as_str().unwrap());
    let mut announce = || {
        let about = json!({"key": null, "fileName": "2.f|n|m", "fileSize": 5});
        app.call("POST", &format!("{item}/attachment/v2"), about).ok().json()["attachmentId"].clone()
    };
    let (old, new) = (announce(), announce());
    s.kill();
    // its id, then when it was announced
    let id = u128::from_str_radix(&old.as_str().unwrap().replace('-', ""), 16).unwrap().to_le_bytes();
    let log = s.sql("SELECT block FROM nuthatch_log ORDER BY at").concat().concat();
    let at = log.windows(16).position(|w| w == id).unwrap() + 16;
    let since = u64::from_le_bytes(log[at..at + 8].try_into().unwrap());
    let moved = |to: u64| [&id[..], &to.to_le_bytes()].concat();
    assert_eq!(edit_log(&s, &moved(since), &moved(since - 86_400_001)), 1);
    s.boot();
    app.reconnect(&s);
    let left = app.sync()["ciphers"][0]["attachments"].clone();
    assert_eq!((left.as_array().unwrap().len(), &left[0]["id"]), (1, &new));
}
