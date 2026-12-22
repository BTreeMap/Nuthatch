//! What is there after a stop, a restore or damage.

mod common;

use common::*;
use nuthatch_core::crypto::hash;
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

#[test]
fn everything_answered_survives_a_kill_while_writing() {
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
            s.kill();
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
fn a_sign_in_request_outlives_a_restart_at_every_step() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut laptop = App::login(&s, &key, 1);
    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "k", "accessCode": "c"});
    let ask = laptop.http.call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok().json();
    let id = ask["id"].as_str().unwrap();
    let mut restart = |app: &mut App| {
        s.kill();
        s.boot();
        app.reconnect(&s);
    };
    restart(&mut laptop);
    assert_eq!(laptop.get("/api/auth-requests/pending")["data"][0]["id"], id);
    let look = format!("/api/auth-requests/{id}/response?code=c");
    assert_eq!(laptop.http.call("GET", &look, &[], b"").ok().json()["requestApproved"], false);
    let yes = json!({"key": "4.c2VhbGVk", "requestApproved": true});
    laptop.call("PUT", &format!("/api/auth-requests/{id}"), yes).ok();
    restart(&mut laptop);
    assert_eq!(laptop.http.call("GET", &look, &[], b"").ok().json()["key"], "4.c2VhbGVk");
    let grant = form(&[
        ("grant_type", "password"),
        ("username", "a@example.org"),
        ("password", "c"),
        ("authRequest", id),
        ("deviceIdentifier", &device_id(2)),
        ("deviceType", "1"),
    ]);
    laptop.http.call("POST", "/identity/connect/token", &[], &grant).ok();
    restart(&mut laptop);
    assert_eq!(laptop.http.call("POST", "/identity/connect/token", &[], &grant).status, 400, "used twice");
    assert_eq!(laptop.get("/api/devices")["data"].as_array().unwrap().len(), 2);
}

/// Two accounts, each with items and one of them with an attachment's contents.
fn two(s: &Server) -> [App; 2] {
    ["a@example.org", "b@example.org"].map(|email| {
        let key = join(s, email);
        let mut app = App::login(s, &key, 1);
        for i in 0..5 {
            app.call("POST", "/api/ciphers", cipher(&format!("2.{email} {i}|x|y"))).ok();
        }
        app
    })
}

/// The account's id as PostgreSQL writes it.
fn owner(app: &mut App) -> String {
    app.sync()["profile"]["id"].as_str().unwrap().to_owned()
}

#[test]
fn damage_shuts_one_account_and_no_other() {
    let mut s = Server::start();
    let [mut a, mut b] = two(&s);
    let (before, others) = (sorted(a.sync()), sorted(b.sync()));
    let (whose, other) = (owner(&mut a), owner(&mut b));
    // contents that only a readable account can disown
    s.sql(&format!("INSERT INTO nuthatch_file VALUES ('{whose}', uuidv4(), 0, 'x')"));
    s.kill();
    s.sql("CREATE TABLE copy AS SELECT * FROM nuthatch_log");
    let third =
        "(SELECT version FROM nuthatch_log WHERE owner = '{whose}' ORDER BY version OFFSET 2 LIMIT 1)";
    let first = "(SELECT min(version) FROM nuthatch_log WHERE owner = '{whose}')";
    let row = "owner = '{whose}' AND version = ";
    for (change, says) in [
        // one bit of what it holds, of its checksum, of its kind
        (format!("UPDATE nuthatch_log SET body = set_bit(body, 800, 1 - get_bit(body, 800)) WHERE {row}{third}"), "is damaged"),
        (format!("UPDATE nuthatch_log SET body = set_bit(body, 100, 1 - get_bit(body, 100)) WHERE {row}{third}"), "is damaged"),
        (format!("UPDATE nuthatch_log SET body = set_byte(body, 1, 0) WHERE {row}{third}"), "is damaged"),
        // cut, gone, or in another's place
        (format!("UPDATE nuthatch_log SET body = substring(body FROM 1 FOR 20) WHERE {row}{third}"), "is damaged"),
        (format!("UPDATE nuthatch_log SET body = '' WHERE {row}{third}"), "is damaged"),
        (format!("DELETE FROM nuthatch_log WHERE {row}{third}"), "is damaged"),
        (format!("DELETE FROM nuthatch_log WHERE {row}{first}"), "is damaged"),
        (
            "UPDATE nuthatch_log l SET body = o.body FROM nuthatch_log o WHERE l.owner = '{whose}' AND o.owner = '{other}' \
             AND o.version = l.version".to_owned(),
            "is damaged",
        ),
        // of a later release
        (format!("UPDATE nuthatch_log SET body = set_byte(body, 0, 2) WHERE {row}{third}"), "too old"),
    ] {
        s.sql(&change.replace("{whose}", &whose).replace("{other}", &other));
        s.boot();
        assert!(s.said.contains(says) && s.said.contains(&whose), "{change}: {}", s.said);
        assert_eq!(s.said.lines().count(), 1, "{}", s.said);
        a.reconnect(&s);
        b.reconnect(&s);
        let refused = a.call("GET", "/api/sync", Value::Null);
        assert_eq!((refused.status, refused.message().contains("cannot read the data")), (500, true));
        assert_eq!(sorted(b.sync()), others);
        b.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok();
        s.kill();
        assert_eq!(s.sql("SELECT FROM nuthatch_file").len(), 1);
        s.sql(&format!("DELETE FROM nuthatch_log WHERE owner IN ('{whose}', '{other}')"));
        s.sql("INSERT INTO nuthatch_log SELECT * FROM copy");
    }
    s.boot();
    a.reconnect(&s);
    assert_eq!(s.said, "");
    assert_eq!(sorted(a.sync()), before);
    assert_eq!(s.sql("SELECT FROM nuthatch_file").len(), 0);
}

fn count(rows: Vec<Vec<bytes::Bytes>>) -> i64 {
    i64::from_be_bytes(rows[0][0][..].try_into().unwrap())
}

#[test]
fn a_log_is_folded_when_it_has_grown_large() {
    let mut s = Server::start();
    let [mut a, mut b] = two(&s);
    let big = "x".repeat(200_000);
    let made = a.call("POST", "/api/ciphers", cipher(&format!("2.{big}|x|y"))).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    for _ in 0..200 {
        a.call("PUT", &format!("{path}/partial"), json!({"folderId": null, "favorite": true})).ok();
    }
    let whose = owner(&mut a);
    let of = |what: &str, which: &str| {
        count(s.sql(&format!("SELECT {what}::bigint FROM nuthatch_log WHERE owner {which} '{whose}'")))
    };
    let size = of("sum(length(body))", "=");
    assert!(size < 2 << 20, "40 MB written, {size} bytes kept");
    // one to join, one to sign in, then one for each change
    assert_eq!(of("max(version)", "="), 208);
    assert_eq!((of("count(*)", "<>"), of("max(version)", "<>")), (7, 7));
    let before = [a.sync(), b.sync()].map(sorted);
    s.kill();
    s.boot();
    a.reconnect(&s);
    b.reconnect(&s);
    assert_eq!([a.sync(), b.sync()].map(sorted), before);
}

#[test]
fn a_backup_made_while_the_server_works_can_be_restored() {
    let mut s = Server::start();
    let [mut a, mut b] = two(&s);
    let big = "x".repeat(200_000);
    let made = a.call("POST", "/api/ciphers", cipher(&format!("2.{big}|x|y"))).ok().json();
    let before = [a.sync(), b.sync()].map(sorted);
    // what pg_dump does: one snapshot, then the rows
    let mut dump = database(&s.database);
    dump.rows("BEGIN ISOLATION LEVEL REPEATABLE READ").unwrap();
    let rows = count(dump.rows("SELECT count(*) FROM nuthatch_log").unwrap());
    let path = format!("/api/ciphers/{}/partial", made["id"].as_str().unwrap());
    let mut most = rows;
    while count(s.sql("SELECT count(*) FROM nuthatch_log")) >= most {
        most = count(s.sql("SELECT count(*) FROM nuthatch_log"));
        a.call("PUT", &path, json!({"folderId": null, "favorite": true})).ok();
    }
    b.call("DELETE", "/api/accounts", Value::Null).ok();
    let mut restored = Server::new();
    restored.boot();
    restored.kill();
    copy(&mut dump, &restored, "");
    s.kill();
    restored.boot();
    assert_eq!(count(restored.sql("SELECT count(*) FROM nuthatch_log")), rows);
    a.reconnect(&restored);
    b.reconnect(&restored);
    assert_eq!([a.sync(), b.sync()].map(sorted), before);
}

#[test]
fn one_account_moves_to_another_database() {
    let s = Server::start();
    let [mut a, mut b] = two(&s);
    let item = a.sync()["ciphers"][0]["id"].as_str().unwrap().to_owned();
    let about = json!({"key": "2.k|e|y", "fileName": "2.f|n|m", "fileSize": 5});
    let told = a.call("POST", &format!("/api/ciphers/{item}/attachment/v2"), about).ok().json();
    let file = format!("/api/ciphers/{item}/attachment/{}", told["attachmentId"].as_str().unwrap());
    let sent =
        b"--b\r\nContent-Disposition: form-data; name=\"data\"; filename=\"f\"\r\n\r\nabcde\r\n--b--\r\n";
    let bearer = format!("Bearer {}", a.token);
    let kind = "multipart/form-data; boundary=b";
    a.http.call("POST", &file, &[("authorization", &bearer), ("content-type", kind)], sent).ok();
    let paths =
        ["/api/sync?excludeDomains=true", "/api/devices", "/api/accounts/profile", "/api/webauthn", &file];
    let mut all = |s: &Server| {
        a.reconnect(s);
        paths.map(|path| {
            let mut answer = a.get(path);
            // a link holds the time
            answer.as_object_mut().unwrap().remove("url");
            if path.contains("sync") { sorted(answer) } else { answer }
        })
    };
    let before = all(&s);
    let whose = before[0]["profile"]["id"].as_str().unwrap().to_owned();

    let mut other = Server::new();
    other.boot();
    other.kill();
    copy(&mut database(&s.database), &other, &format!("WHERE owner = '{whose}'"));
    other.boot();
    assert_eq!(all(&other), before);
    let url = a.get(&file)["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap().to_owned();
    assert_eq!(a.http.call("GET", &url, &[], b"").ok().body, b"abcde");
    // it goes on as before, and nobody came along
    a.call("POST", "/api/ciphers", cipher("2.more|x|y")).ok();
    b.reconnect(&other);
    assert_eq!(b.call("GET", "/api/sync", Value::Null).status, 401);
    assert_eq!(count(other.sql("SELECT count(DISTINCT owner) FROM nuthatch_log")), 1);
}

#[test]
fn whoever_leaves_leaves_nothing_and_may_come_back() {
    let mut s = Server::start();
    let (invite, email) = s.invite("a@example.org");
    let mut http = Http::new(s.port);
    let mut join = || {
        let body = json!({"invite": invite, "email": email}).to_string();
        let options = http.call("POST", "/api/join/options", &[], body.as_bytes()).ok().json();
        let user = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            options["options"]["user"]["id"].as_str().unwrap(),
        );
        let key = Passkey::new(user.unwrap());
        let body = json!({
            "invite": invite, "email": email, "keys": keys(), "passkey": new_passkey(&key, &options["options"]),
        });
        http.call("POST", "/api/join", &[], body.to_string().as_bytes()).ok();
        key
    };
    let rows = |s: &Server| s.sql("SELECT length(body)::bigint, version FROM nuthatch_log ORDER BY version");
    let key = join();
    let mut app = App::login(&s, &key, 1);
    app.call("POST", "/api/ciphers", cipher("2.old|x|y")).ok();
    let old = app.token.clone();
    app.call("DELETE", "/api/accounts", Value::Null).ok();
    assert_eq!(app.call("GET", "/api/sync", Value::Null).status, 401);
    // a random id and a number stay, so that no version is ever used twice
    let left = rows(&s);
    assert_eq!(
        (left.len(), count(left.clone()), i64::from_be_bytes(left[0][1][..].try_into().unwrap())),
        (1, 34, 4)
    );
    assert_eq!(s.sql("SELECT FROM nuthatch_address").len(), 0);

    let key = join();
    let mut app = App::login(&s, &key, 1);
    app.call("POST", "/api/ciphers", cipher("2.new|x|y")).ok();
    for _ in 0..2 {
        let sync = app.sync();
        assert_eq!(
            (sync["ciphers"].as_array().unwrap().len(), &sync["ciphers"][0]["name"]),
            (1, &json!("2.new|x|y"))
        );
        s.kill();
        s.boot();
        app.reconnect(&s);
    }
    assert_ne!(old, app.token);
    assert_eq!(rows(&s).len(), 4);
}

/// Puts other bytes of the same length in the rows, with checksums to match.
fn edit_log(s: &Server, from: &[u8], to: &[u8]) -> usize {
    let mut db = database(&s.database);
    db.prepare("put", "UPDATE nuthatch_log SET body = $3 WHERE owner = $1 AND version = $2").unwrap();
    let mut edits = 0;
    for row in db.rows("SELECT owner, version, body FROM nuthatch_log").unwrap() {
        let mut body = row[2].to_vec();
        while let Some(i) = body.windows(from.len()).position(|w| w == from) {
            body[i..i + to.len()].copy_from_slice(to);
            edits += 1;
        }
        let little = |b: &[u8]| b.iter().rev().copied().collect::<Vec<_>>();
        let tag = hash(&[&body[..2], &little(&row[0]), &little(&row[1]), &body[34..]].concat());
        body[2..34].copy_from_slice(&tag);
        db.bind("put", &[&[&row[0]], &[&row[1]], &[&body]]).unwrap();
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
    let log = s.sql("SELECT body FROM nuthatch_log ORDER BY version").concat().concat();
    let at = log.windows(16).position(|w| w == id).unwrap() + 16;
    let since = u64::from_le_bytes(log[at..at + 8].try_into().unwrap());
    let moved = |to: u64| [&id[..], &to.to_le_bytes()].concat();
    assert_eq!(edit_log(&s, &moved(since), &moved(since - 86_400_001)), 1);
    s.boot();
    app.reconnect(&s);
    let left = app.sync()["ciphers"][0]["attachments"].clone();
    assert_eq!((left.as_array().unwrap().len(), &left[0]["id"]), (1, &new));
}
