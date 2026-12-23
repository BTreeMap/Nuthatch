//! What is answered, and to whom, when PostgreSQL fails or refuses. The server goes on.

mod common;

use common::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const IDLE: &str = "state <> 'active'";
const WAITING: &str = "wait_event_type = 'Lock'";

/// Ends the server's connections that are idle, or that wait for somebody's lock.
fn disconnect(s: &Server, which: &str) -> usize {
    s.sql(&format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() \
         AND application_name = 'nuthatch' AND pid <> pg_backend_pid() AND {which}"
    ))
    .len()
}

/// The server's connections, each by its process in PostgreSQL.
fn connections(s: &Server) -> Vec<Vec<bytes::Bytes>> {
    s.sql(
        "SELECT pid FROM pg_stat_activity WHERE datname = current_database() \
         AND application_name = 'nuthatch' AND pid <> pg_backend_pid()",
    )
}

const STALE: &str = "was not saved: its data is not as this server left it";

/// How often each name is in the vault.
fn names(app: &mut App) -> HashMap<String, usize> {
    let mut all = HashMap::new();
    for c in app.sync()["ciphers"].as_array().unwrap() {
        *all.entry(c["name"].as_str().unwrap().to_owned()).or_default() += 1;
    }
    all
}

/// Makes one account's saves fail in PostgreSQL.
fn refuse(s: &Server, owner: &str) {
    s.sql("CREATE OR REPLACE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the disk is full''; END'");
    s.sql(&format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON nuthatch_log FOR EACH ROW WHEN (NEW.owner = '{owner}') \
         EXECUTE FUNCTION refuse()"
    ));
}

fn owner(app: &mut App) -> String {
    app.sync()["profile"]["id"].as_str().unwrap().to_owned()
}

/// Eight devices of two accounts save as fast as they can while `trouble` goes on. It can ask how many changes were
/// saved and refused so far. Then every answer must be true.
fn answers_are_true(says: &[&'static str], trouble: impl Fn(&Server, &dyn Fn() -> [usize; 2])) {
    let mut s = Server::start().may_say(says);
    let keys = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let pid = s.pid();
    let (saved, refused, over) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()), AtomicBool::new(false));
    std::thread::scope(|scope| {
        let _end = Ends(&over);
        for n in 0..8 {
            let mut app = App::login(&s, &keys[n % 2], 10 + n as u32);
            let (saved, refused, over) = (&saved, &refused, &over);
            scope.spawn(move || {
                for i in 0.. {
                    if over.load(Ordering::Relaxed) {
                        break;
                    }
                    let name = format!("2.{n} {i}|x|y");
                    let answer = app.call("POST", "/api/ciphers", cipher(&name));
                    match answer.status {
                        200 => saved.lock().unwrap().push((n % 2, name)),
                        503 if answer.message().contains("could not save") => {
                            refused.lock().unwrap().push((n % 2, name));
                        }
                        status => panic!("{status} {}", answer.message()),
                    }
                }
            });
        }
        trouble(&s, &|| [&saved, &refused].map(|all| all.lock().unwrap().len()));
    });
    let mut apps = [0, 1].map(|n| App::login(&s, &keys[n], 1));
    for restarted in [false, true] {
        let kept = apps.each_mut().map(names);
        for (n, name) in saved.lock().unwrap().iter() {
            assert_eq!(kept[*n].get(name), Some(&1), "{name} was answered");
        }
        for (n, name) in refused.lock().unwrap().iter() {
            assert_eq!(kept[*n].get(name), None, "{name} was refused");
        }
        let all: usize = kept.iter().map(HashMap::len).sum();
        assert_eq!(all, saved.lock().unwrap().len(), "nothing else is there");
        if !restarted {
            assert_eq!(s.pid(), pid);
            s.kill();
            s.boot();
            apps.iter_mut().for_each(|app| app.reconnect(&s));
        }
    }
}

/// Waits for so many more. Every one of them starts the clock again: slow is not stuck.
#[track_caller]
fn more(count: impl Fn() -> usize, by: usize) {
    let before = count();
    (1..=by).for_each(|n| eventually(|| count() >= before + n));
}

#[test]
fn every_answer_is_true_while_connections_are_lost() {
    answers_are_true(&LOST, |s, saved| {
        // a dozen times, and until it hit a save
        for round in 0.. {
            if round >= 12 && saved()[1] > 0 {
                break;
            }
            assert!(round < 100, "no save was hit");
            std::thread::sleep(Duration::from_millis(150));
            let old = connections(s);
            while disconnect(s, IDLE) == 0 {}
            // Three new ones = server got over it. Before that, next save may still be lost.
            eventually(|| {
                let new = connections(s);
                new.len() == 3 && !new.iter().any(|one| old.contains(one))
            });
            more(|| saved()[0], 50);
        }
    });
}

#[test]
fn every_answer_is_true_while_saves_are_refused() {
    answers_are_true(&["the disk is full"], |s, saved| {
        s.sql(
            "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
             'BEGIN IF random() < 0.2 THEN RAISE EXCEPTION ''the disk is full''; END IF; RETURN NEW; END'",
        );
        s.sql("CREATE TRIGGER refuse BEFORE INSERT ON nuthatch_log FOR EACH ROW EXECUTE FUNCTION refuse()");
        more(|| saved()[0], 1000);
        assert!(saved()[1] > 0);
        // the end has to be told apart from the trouble
        s.sql("DROP TRIGGER refuse ON nuthatch_log");
    });
}

#[test]
fn a_save_of_unknown_outcome_is_looked_up() {
    let mut s = Server::new().may_say(&LOST);
    let relay = Relay::to(&s.database);
    s.env.push(("DATABASE_URL", relay.url.clone()));
    s.boot();
    let keys = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let (mut app, mut other) = (App::login(&s, &keys[0], 1), App::login(&s, &keys[1], 1));
    let mut socket = listen(&s, &app);
    assert_eq!(socket.hears(), b"{}\x1e");
    for round in 0..5 {
        for when in [Cut::Before, Cut::After] {
            let name = format!("2.{round} {}|x|y", when as u8);
            relay.cut(when);
            let answer = app.call("POST", "/api/ciphers", cipher(&name));
            if when == Cut::Before {
                assert_eq!(answer.status, 503);
                assert!(answer.message().contains("could not save this change"), "{}", answer.message());
                assert_eq!(names(&mut app).get(&name), None);
            } else {
                // what the app is told is what a restart would find
                let made = answer.ok().json();
                assert_eq!(app.get(&format!("/api/ciphers/{}", made["id"].as_str().unwrap())), made);
                assert_eq!(names(&mut app).get(&name), Some(&1));
            }
            // everyone else had to wait at most, and all can save
            other.call("POST", "/api/ciphers", cipher(&name)).ok();
            app.call("POST", "/api/ciphers", cipher(&format!("2.{round} then {}|x|y", when as u8))).ok();
        }
    }
    let before = names(&mut app);
    assert_eq!(before.len(), 15);
    assert_eq!(names(&mut other).len(), 10);
    // its device was told to look
    assert!(!socket.heard().is_empty());
    s.kill();
    s.boot();
    app.reconnect(&s);
    assert_eq!(names(&mut app), before);
}

#[test]
fn a_refused_save_undoes_itself_and_shuts_nobody_out() {
    let mut s = Server::start().may_say(&["the disk is full"]);
    let keys = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let [mut a, mut b] = [0, 1].map(|n| App::login(&s, &keys[n], 1));
    let made = a.call("POST", "/api/ciphers", cipher("2.one|x|y")).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let before = a.sync();
    refuse(&s, before["profile"]["id"].as_str().unwrap());
    let mut edit = cipher("2.two|x|y");
    edit["lastKnownRevisionDate"] = made["revisionDate"].clone();
    for (method, path, body) in [
        ("PUT", &*path, edit),
        ("POST", "/api/ciphers", cipher("2.new|x|y")),
        ("DELETE", &path, Value::Null),
        ("DELETE", "/api/accounts", Value::Null),
    ] {
        let refused = a.call(method, path, body);
        assert_eq!((refused.status, refused.message().contains("could not save")), (503, true));
        assert_eq!(a.sync(), before, "{method} {path}");
        b.call("POST", "/api/ciphers", cipher("2.b|x|y")).ok();
    }
    // a sign-in that is not saved is none
    let options = b.http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
    let body = login_body(&keys[0], &options, &device_id(7), "2");
    let refused = b.http.call("POST", "/identity/connect/token", &[], &body);
    assert_eq!((refused.status, refused.json().get("access_token")), (503, None));
    assert_eq!(a.get("/api/devices")["data"].as_array().unwrap().len(), 1);
    assert!(s.line().contains("the disk is full"));

    s.sql("DROP TRIGGER refuse ON nuthatch_log");
    // the passkey did not use up the challenge either
    b.http.call("POST", "/identity/connect/token", &[], &body).ok();
    a.call("POST", "/api/ciphers", cipher("2.new|x|y")).ok();
    a.call("DELETE", "/api/accounts", Value::Null).ok();
    assert_eq!(names(&mut b).get("2.b|x|y"), Some(&4));
}

#[test]
fn whose_joining_is_not_saved_can_join_again() {
    let s = Server::start().may_say(&["changes could not be saved. PostgreSQL: no"]);
    s.sql("CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''no''; END'");
    s.sql("CREATE TRIGGER refuse BEFORE INSERT ON nuthatch_log EXECUTE FUNCTION refuse()");
    let (invite, email) = s.invite("a@example.org");
    let mut http = Http::new(s.port);
    let mut join = |status: u16| {
        let body = json!({"invite": invite, "email": email}).to_string();
        let options = http.call("POST", "/api/join/options", &[], body.as_bytes()).ok().json();
        let key = Passkey::new(vec![0; 16]);
        let body = json!({
            "invite": invite, "email": email, "keys": keys(), "passkey": new_passkey(&key, &options["options"]),
        });
        assert_eq!(http.call("POST", "/api/join", &[], body.to_string().as_bytes()).status, status);
    };
    join(503);
    join(503);
    assert_eq!(s.sql("SELECT FROM nuthatch_address").len(), 0);
    s.sql("DROP TRIGGER refuse ON nuthatch_log");
    join(200);
    // an address is whose the database says, whether this server knows of it or not
    s.sql("INSERT INTO nuthatch_address VALUES ('b@example.org', uuidv4())");
    let (invite, email) = s.invite("b@example.org");
    let body = json!({"invite": invite, "email": email}).to_string();
    let taken = Http::new(s.port).call("POST", "/api/join/options", &[], body.as_bytes());
    assert_eq!((taken.status, taken.message().contains("already an account")), (403, true));
}

#[test]
fn an_old_copy_saves_nothing() {
    let s = Server::steady().may_say(&LOST).may_say(&[STALE, "is damaged at version"]);
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    for i in 0..3 {
        app.call("POST", "/api/ciphers", cipher(&format!("2.{i}|x|y"))).ok();
    }
    let whose = owner(&mut app);
    // as if the server had been away while another one wrote and folded: its next version is free again
    s.sql("CREATE TABLE copy AS SELECT * FROM nuthatch_log");
    let newest = "(SELECT max(version) FROM nuthatch_log)";
    for change in [
        // another row in the place of the next one
        format!(
            "INSERT INTO nuthatch_log SELECT owner, version + 1, body FROM nuthatch_log WHERE version = {newest}"
        ),
        format!("UPDATE nuthatch_log SET version = version + 7 WHERE version = {newest}"),
    ] {
        s.sql(&change);
        let rows = s.sql("SELECT version, body FROM nuthatch_log ORDER BY version");
        let refused = app.call("POST", "/api/ciphers", cipher("2.late|x|y"));
        assert_eq!(refused.status, 503, "{change}");
        assert_eq!(s.sql("SELECT version, body FROM nuthatch_log ORDER BY version"), rows, "{change}");
        s.sql("DELETE FROM nuthatch_log");
        s.sql("INSERT INTO nuthatch_log SELECT * FROM copy");
        // those rows were damage, and an account that is shut stays so until the server starts again
        disconnect(&s, IDLE);
        eventually(|| app.call("GET", "/api/sync", Value::Null).status == 200);
    }
    // rows that were there before, as after a restore: this one goes on from them
    let old = s.sql("SELECT FROM nuthatch_log").len();
    app.call("POST", "/api/ciphers", cipher("2.undone|x|y")).ok();
    app.call("POST", "/api/ciphers", cipher("2.undone too|x|y")).ok();
    s.sql(&format!("DELETE FROM nuthatch_log WHERE version > {old}"));
    assert_eq!(app.call("POST", "/api/ciphers", cipher("2.late|x|y")).status, 503);
    assert_eq!(names(&mut app).len(), 3);
    app.call("POST", "/api/ciphers", cipher("2.next|x|y")).ok();
    assert_eq!(names(&mut app).len(), 4);

    // rows that another server wrote and folded: the version this one would write next is free, and still refused
    let mut other = Server::new();
    other.boot();
    other.kill();
    copy(&mut database(&s.database), &other, "");
    other.boot();
    app.reconnect(&other);
    let big = "x".repeat(300_000);
    for i in 0..5 {
        app.call("POST", "/api/ciphers", cipher(&format!("2.theirs {i}|{big}|y"))).ok();
    }
    let theirs = app.sync();
    let version = |s: &Server, which: &str| {
        let row = s.sql(&format!("SELECT {which}(version) FROM nuthatch_log WHERE owner = '{whose}'"));
        i64::from_be_bytes(row[0][0][..].try_into().unwrap())
    };
    eventually(|| version(&other, "min") > version(&s, "max") + 1);
    other.kill();
    s.sql("DELETE FROM nuthatch_log");
    s.sql("DELETE FROM nuthatch_address");
    copy(&mut database(&other.database), &s, "");
    app.reconnect(&s);
    assert_eq!(app.call("POST", "/api/ciphers", cipher("2.late|x|y")).status, 503);
    assert_eq!(app.sync(), theirs);
    app.call("POST", "/api/ciphers", cipher("2.next|x|y")).ok();
    // six of its own, "next" twice among them, and five of the other's
    assert_eq!(names(&mut app).values().sum::<usize>(), 10);
}

#[test]
fn one_accounts_refused_save_is_nobody_elses() {
    let s = Server::steady().may_say(&[STALE]);
    let keys = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let over = AtomicBool::new(false);
    let mut a = App::login(&s, &keys[0], 1);
    let whose = owner(&mut a);
    let total = std::thread::scope(|scope| {
        let end = Ends(&over);
        let others: Vec<_> = (0..4)
            .map(|n| {
                let mut b = App::login(&s, &keys[1], 10 + n);
                let over = &over;
                scope.spawn(move || {
                    let mut saved = 0;
                    while !over.load(Ordering::Relaxed) {
                        b.call("POST", "/api/ciphers", cipher("2.b|x|y")).ok();
                        saved += 1;
                    }
                    saved
                })
            })
            .collect();
        for _ in 0..30 {
            a.call("POST", "/api/ciphers", cipher("2.gone|x|y")).ok();
            s.sql(&format!(
                "DELETE FROM nuthatch_log l WHERE owner = '{whose}' \
                 AND version = (SELECT max(version) FROM nuthatch_log WHERE owner = l.owner)"
            ));
            assert_eq!(a.call("POST", "/api/ciphers", cipher("2.late|x|y")).status, 503);
            assert_eq!(names(&mut a).len(), 0);
        }
        drop(end);
        others.into_iter().map(|t| t.join().unwrap()).sum::<usize>()
    });
    let mut b = App::login(&s, &keys[1], 1);
    assert_eq!(names(&mut b)["2.b|x|y"], total);
}

#[test]
fn requests_wait_for_the_database_and_not_for_ever() {
    let mut s = Server::new().may_say(&LOST).may_say(&["another server is using", "waiting for"]);
    let relay = Relay::to(&s.database);
    s.env.push(("DATABASE_URL", relay.url.clone()));
    s.boot();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    app.call("POST", "/api/ciphers", cipher("2.one|x|y")).ok();
    let before = app.sync();
    // the server's lock is taken by the time it comes back
    let lock = i64::from_be_bytes(*b"nuthatch");
    let mut holder = database(&s.database);
    let waiting = "SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
                   AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
    std::thread::scope(|scope| {
        let holds = scope.spawn(|| holder.rows(&format!("SELECT pg_advisory_lock({lock})")).map(drop));
        eventually(|| s.sql(waiting).len() == 1);
        disconnect(&s, IDLE);
        holds.join().unwrap().unwrap();
    });
    s.says("is lost, and requests wait for it");
    let start = Instant::now();
    let mut second = App::from(Http::new(s.port), app.login.clone(), 1);
    std::thread::scope(|scope| {
        let get = scope.spawn(|| second.call("GET", "/api/sync", Value::Null));
        let put = app.call("POST", "/api/ciphers", cipher("2.two|x|y"));
        for answer in [get.join().unwrap(), put] {
            assert_eq!((answer.status, answer.message().contains("cannot reach its database")), (503, true));
        }
    });
    assert!((10..30).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
    // even if it is thrown out while it waits its turn
    eventually(|| s.sql(waiting).len() == 1);
    assert_eq!(disconnect(&s, WAITING), 1);
    // what needs nobody's data is there all the time
    assert_eq!(app.http.call("GET", "/alive", &[], b"").status, 200);
    std::thread::scope(|scope| {
        let get = scope.spawn(|| second.call("GET", "/api/sync?excludeDomains=true", Value::Null));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!get.is_finished());
        holder.rows(&format!("SELECT pg_advisory_unlock({lock})")).unwrap();
        assert_eq!(get.join().unwrap().ok().json(), before);
    });
}

#[test]
fn an_upload_ends_with_the_connection_and_can_be_repeated() {
    let s = Server::start().may_say(&LOST);
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let item =
        app.call("POST", "/api/ciphers", cipher("2.a|x|y")).ok().json()["id"].as_str().unwrap().to_owned();
    let about = json!({"key": null, "fileName": "2.f|n|m", "fileSize": 700_000});
    let told = app.call("POST", &format!("/api/ciphers/{item}/attachment/v2"), about).ok().json();
    let path = format!("/api/ciphers/{item}/attachment/{}", told["attachmentId"].as_str().unwrap());
    let head = b"--b\r\nContent-Disposition: form-data; name=\"data\"; filename=\"f\"\r\n\r\n";
    let body = [&head[..], &vec![7; 700_000], b"\r\n--b--\r\n"].concat();
    let bearer = format!("Bearer {}", app.token);
    let headers = [("authorization", &*bearer), ("content-type", "multipart/form-data; boundary=b")];
    // all of it has come, and none is saved
    let mut slow = database(&s.database);
    slow.rows("BEGIN").unwrap();
    slow.rows("LOCK TABLE nuthatch_file IN EXCLUSIVE MODE").unwrap();
    let http = &mut app.http;
    let answer = std::thread::scope(|scope| {
        let send = scope.spawn(|| http.call("POST", &path, &headers, &body));
        while disconnect(&s, WAITING) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        slow.rows("COMMIT").unwrap();
        send.join().unwrap()
    });
    assert_eq!((answer.status, answer.message().contains("could not save this file")), (500, true));
    app.http.call("POST", &path, &headers, &body).ok();
    let url = app.get(&path)["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap().to_owned();
    assert!(app.http.call("GET", &url, &[], b"").ok().body == vec![7; 700_000]);
}

#[test]
fn an_answer_that_waits_too_long_says_that_it_does_not_know() {
    let s = Server::start();
    let keys = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let [mut a, mut b] = [0, 1].map(|n| App::login(&s, &keys[n], 1));
    let before = b.sync();
    let mut slow = database(&s.database);
    slow.rows("BEGIN").unwrap();
    slow.rows("LOCK TABLE nuthatch_log IN EXCLUSIVE MODE").unwrap();
    let start = Instant::now();
    std::thread::scope(|scope| {
        let put = scope.spawn(|| a.call("POST", "/api/ciphers", cipher("2.slow|x|y")));
        while !put.is_finished() {
            // who changes nothing does not wait
            assert_eq!(b.sync(), before);
            std::thread::sleep(Duration::from_millis(100));
        }
        let answer = put.join().unwrap();
        assert_eq!((answer.status, answer.message().contains("cannot tell yet")), (503, true));
    });
    assert!((10..30).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
    slow.rows("COMMIT").unwrap();
    assert_eq!(names(&mut a).get("2.slow|x|y"), Some(&1));
}

#[test]
fn a_made_up_account_is_looked_for_and_forgotten() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let secret =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &app.refresh).unwrap();
    for i in 0..200_u8 {
        let mut secret = secret.clone();
        secret[0] ^= i + 1;
        let refresh = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, secret);
        let body =
            form(&[("grant_type", "refresh_token"), ("client_id", "browser"), ("refresh_token", &refresh)]);
        // several at once in one connection are answered one after the other
        let head = format!(
            "POST /identity/connect/token HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        std::io::Write::write_all(&mut app.http.stream, &[head.as_bytes(), &body].concat().repeat(3))
            .unwrap();
        for _ in 0..3 {
            assert_eq!(app.http.read().unwrap().status, 401);
        }
    }
    app.sync();

    // a flood of them starves nobody: a save that waits too long is refused
    let (over, lookups) = (AtomicBool::new(false), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        let _end = Ends(&over);
        for n in 0..8_u8 {
            let (s, secret, over, lookups) = (&s, &secret, &over, &lookups);
            scope.spawn(move || {
                let (mut http, mut secret, mut i) = (Http::new(s.port), secret.clone(), 0_u64);
                while !over.load(Ordering::Relaxed) {
                    i += 1;
                    secret[..8].copy_from_slice(&i.to_le_bytes());
                    secret[8] = n;
                    let refresh =
                        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &secret);
                    let body = form(&[
                        ("grant_type", "refresh_token"),
                        ("client_id", "browser"),
                        ("refresh_token", &refresh),
                    ]);
                    assert_eq!(http.call("POST", "/identity/connect/token", &[], &body).status, 401);
                    lookups.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        eventually(|| lookups.load(Ordering::Relaxed) > 100);
        let before = lookups.load(Ordering::Relaxed);
        for i in 0..200 {
            app.call("POST", "/api/ciphers", cipher(&format!("2.{i}|x|y"))).ok();
        }
        assert!(lookups.load(Ordering::Relaxed) > before + 100, "the flood was over too soon");
    });
}
