//! What is there after stop, restore or damage.

mod common;

use common::*;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[test]
fn everything_answered_survives_a_kill() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let folder = app.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok().json();
    for i in 0..50 {
        let mut c = cipher(&i.to_string());
        c["folderId"] = folder["id"].clone();
        let made = app.call("POST", "/api/ciphers", c).ok().json();
        if i % 3 == 0 {
            app.call("DELETE", &format!("/api/ciphers/{}", made["id"].as_str().unwrap()), Value::Null).ok();
        }
    }
    for _ in 0..3 {
        let before = app.sync();
        s.kill();
        s.boot();
        app.reconnect(&s);
        assert_eq!(app.sync(), before);
        app.call("POST", "/api/ciphers", cipher("more")).ok();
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
                        let name = format!("{round} {n} {i}");
                        match app.try_call("POST", "/api/ciphers", cipher(&name)) {
                            Ok(a) => assert_eq!(a.status, 200),
                            Err(_) => break,
                        }
                        answered.lock().unwrap().push(name);
                    }
                });
            }
            // however slow disk is
            let late = Instant::now() + LATE;
            while answered.lock().unwrap().len() < 100 && Instant::now() < late {
                std::thread::sleep(Duration::from_millis(1));
            }
            s.kill();
        });
        s.boot();
        app.reconnect(&s);
        let sync = app.sync();
        let kept: std::collections::HashSet<_> =
            sync["ciphers"].as_array().unwrap().iter().map(envelope).collect();
        let answered = answered.into_inner().unwrap();
        assert!(answered.len() >= 100, "only {} answers", answered.len());
        assert!(answered.iter().all(|name| kept.contains(name)));
    }
}

#[test]
fn the_start_waits_for_postgresql_but_not_for_another_password() {
    let mut s = Server::new();
    let postgres = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("postgres://postgres:wrong@{}/{}", postgres.local_addr().unwrap(), s.database);
    s.env = vec![("DATABASE_URL", url)];
    let mut server = s.spawn();
    // it is still starting
    for _ in 0..3 {
        drop(postgres.accept().unwrap());
    }
    assert!(server.line().contains("waiting for"));
    let mut stream = postgres.accept().unwrap().0;
    let _ = stream.read(&mut [0; 1000]).unwrap();
    let why = b"SFATAL\0C28P01\0Mpassword authentication failed\0\0";
    stream.write_all(&[b"E", &(why.len() as u32 + 4).to_be_bytes()[..], why].concat()).unwrap();
    let said = s.adopt(server).unwrap_err();
    assert!(said.contains("cannot use") && said.contains("28P01"), "{said}");
}

#[test]
fn a_second_server_takes_over_when_the_first_stops() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut second = s.spawn();
    let line = second.line();
    assert!(line.contains("waiting for it to stop"), "{line}");
    // had it read log before first one stops, it would miss these
    for i in 0..20 {
        app.call("POST", "/api/ciphers", cipher(&i.to_string())).ok();
    }
    let before = app.sync();
    s.kill();
    s.adopt(second).unwrap();
    app.reconnect(&s);
    assert_eq!(app.sync(), before);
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

fn two(s: &Server) -> [App; 2] {
    ["a@example.org", "b@example.org"].map(|email| {
        let key = join(s, email);
        let mut app = App::login(s, &key, 1);
        for i in 0..5 {
            app.call("POST", "/api/ciphers", cipher(&format!("{email} {i}"))).ok();
        }
        app
    })
}

fn owner(app: &mut App) -> String {
    app.sync()["profile"]["id"].as_str().unwrap().to_owned()
}

#[test]
fn damage_shuts_one_account_and_no_other() {
    let mut s = Server::start();
    let [mut a, mut b] = two(&s);
    let (before, others) = (a.sync(), b.sync());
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
        // one bit of contents, of checksum, of kind
        (format!("UPDATE nuthatch_log SET body = set_bit(body, 800, 1 - get_bit(body, 800)) WHERE {row}{third}"), "is damaged"),
        (format!("UPDATE nuthatch_log SET body = set_bit(body, 100, 1 - get_bit(body, 100)) WHERE {row}{third}"), "is damaged"),
        (format!("UPDATE nuthatch_log SET body = set_byte(body, 1, 0) WHERE {row}{third}"), "is damaged"),
        // cut, gone, in another's place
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
        a.reconnect(&s);
        b.reconnect(&s);
        for _ in 0..2 {
            let refused = a.call("GET", "/api/sync", Value::Null);
            assert_eq!((refused.status, refused.message().contains("cannot read this account's data")), (500, true));
        }
        let said = s.line();
        assert!(said.contains(says) && said.contains(&whose), "{change}: {said}");
        assert_eq!(b.sync(), others);
        b.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok();
        s.kill();
        assert_eq!(s.sql("SELECT FROM nuthatch_file").len(), 1);
        s.sql(&format!("DELETE FROM nuthatch_log WHERE owner IN ('{whose}', '{other}')"));
        s.sql("INSERT INTO nuthatch_log SELECT * FROM copy");
    }
    s.boot();
    a.reconnect(&s);
    assert_eq!(s.said, "");
    assert_eq!(a.sync(), before);
    eventually(|| {
        a.sync();
        s.parts() == 0
    });
}

fn count(rows: Vec<Row>) -> i64 {
    i64::from_be_bytes(rows[0][0][..].try_into().unwrap())
}

#[test]
fn a_log_is_folded_when_it_has_grown_large() {
    let mut s = Server::start();
    let [mut a, mut b] = two(&s);
    let big = "x".repeat(200_000);
    let made = a.call("POST", "/api/ciphers", cipher(&big)).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    for _ in 0..200 {
        a.call("PUT", &format!("{path}/partial"), json!({"folderId": null, "favorite": true})).ok();
    }
    let whose = owner(&mut a);
    let of = |what: &str, which: &str| {
        count(s.sql(&format!("SELECT {what}::bigint FROM nuthatch_log WHERE owner {which} '{whose}'")))
    };
    // of 40 MB
    eventually(|| of("sum(length(body))", "=") < 2 << 20);
    // one to join, one to sign in, then one per change
    assert_eq!(of("max(version)", "="), 208);
    assert_eq!((of("count(*)", "<>"), of("max(version)", "<>")), (7, 7));
    let before = [a.sync(), b.sync()];
    s.kill();
    s.boot();
    a.reconnect(&s);
    b.reconnect(&s);
    assert_eq!([a.sync(), b.sync()], before);
}

/// Device that slept meanwhile asks later, and by then rows say it in another way.
#[test]
fn a_sign_out_is_remembered_until_the_device_signs_in_again() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let [mut a, mut gone] = [1, 2].map(|n| App::login(&s, &key, n));
    a.call("DELETE", &format!("/api/devices/{}", gone.device), Value::Null).ok();
    let rows = || count(s.sql("SELECT count(*) FROM nuthatch_log"));
    let big = cipher(&"x".repeat(200_000));
    let made = a.call("POST", "/api/ciphers", big).ok().json();
    let path = format!("/api/ciphers/{}/partial", made["id"].as_str().unwrap());
    let mut most = rows();
    while rows() >= most {
        assert_eq!(gone.renew(), Renewal::Ended);
        most = rows();
        a.call("PUT", &path, json!({"folderId": null, "favorite": true})).ok();
    }
    for _ in 0..2 {
        s.kill();
        s.boot();
        gone.reconnect(&s);
        assert_eq!(gone.renew(), Renewal::Ended);
        assert_eq!(gone.call("GET", "/api/sync", Value::Null).status, 503);
    }
    let mut back = App::login(&s, &key, 2);
    assert_eq!((back.renew(), gone.renew()), (Renewal::Renewed, Renewal::Unknown));
    back.sync();
}

fn restore(from: &Server) -> Server {
    let mut restored = Server::new();
    restored.boot();
    restored.kill();
    copy(&mut database(&from.database), &restored, "");
    restored
}

/// After a loss, newest copy of a vault may be in an app. Nobody ended these sessions, so no app may hear that.
#[test]
fn a_restore_deletes_no_vault() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let [mut a, mut b] = [1, 2].map(|n| App::login(&s, &key, n));
    let sign_out = |app: &mut App, other: &App| {
        app.call("DELETE", &format!("/api/devices/{}", other.device), Value::Null).ok();
    };
    sign_out(&mut a, &b);
    let mut old = restore(&s);

    let [mut again, mut c] = [2, 3].map(|n| App::login(&s, &key, n));
    sign_out(&mut c, &a);
    assert_eq!([&mut a, &mut b, &mut again, &mut c].map(App::renew), {
        use Renewal::*;
        [Ended, Unknown, Renewed, Renewed]
    });
    s.kill();
    old.boot();
    let mut empty = Server::start();
    for (server, told) in [
        // sign-out of `a` is forgotten, `again` is not taken for `b`
        (&mut old, [Renewal::Renewed, Renewal::Ended, Renewal::Unknown, Renewal::Unknown]),
        (&mut empty, [Renewal::Unknown, Renewal::Unknown, Renewal::Unknown, Renewal::Unknown]),
    ] {
        for (app, told) in [&mut a, &mut b, &mut again, &mut c].into_iter().zip(told) {
            app.reconnect(server);
            assert_eq!(app.renew(), told);
            let live = told == Renewal::Renewed;
            assert_eq!(app.call("GET", "/api/sync", Value::Null).status, if live { 200 } else { 503 });
        }
    }
}

#[test]
fn another_server_secret_signs_no_device_out() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut app, mut page) = (App::login(&s, &key, 1), App::page(&s, &key));
    let before = app.sync();
    s.kill();
    s.env.push(("NUTHATCH_SERVER_SECRET", SECRET.replace("tests", "other tests")));
    s.boot();
    app.reconnect(&s);
    page.reconnect(&s);
    let status = |app: &mut App| app.call("GET", "/api/sync", Value::Null).status;
    // page keeps no vault and has to ask for a passkey
    assert_eq!((status(&mut app), status(&mut page)), (503, 401));
    assert_eq!(app.renew(), Renewal::Renewed);
    assert_eq!(app.sync(), before);
}

#[test]
fn a_backup_made_while_the_server_works_can_be_restored() {
    let mut s = Server::start();
    let [mut a, mut b] = two(&s);
    let big = "x".repeat(200_000);
    let made = a.call("POST", "/api/ciphers", cipher(&big)).ok().json();
    let before = [a.sync(), b.sync()];
    // as pg_dump: one snapshot, then rows
    let mut dump = database(&s.database);
    dump.run("BEGIN ISOLATION LEVEL REPEATABLE READ").unwrap();
    let rows = count(dump.run("SELECT count(*) FROM nuthatch_log").unwrap());
    let path = format!("/api/ciphers/{}/partial", made["id"].as_str().unwrap());
    let mut most = rows;
    while count(s.sql("SELECT count(*) FROM nuthatch_log")) >= most {
        most = count(s.sql("SELECT count(*) FROM nuthatch_log"));
        a.call("PUT", &path, json!({"folderId": null, "favorite": true})).ok();
    }
    b.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok();
    let mut restored = Server::new();
    restored.boot();
    restored.kill();
    copy(&mut dump, &restored, "");
    s.kill();
    restored.boot();
    assert_eq!(count(restored.sql("SELECT count(*) FROM nuthatch_log")), rows);
    a.reconnect(&restored);
    b.reconnect(&restored);
    assert_eq!([a.sync(), b.sync()], before);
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
            // link holds time
            answer.as_object_mut().unwrap().remove("url");
            ordered(answer)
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
    a.call("POST", "/api/ciphers", cipher("more")).ok();
    b.reconnect(&other);
    assert_eq!(b.call("GET", "/api/sync", Value::Null).status, 503);
    assert_eq!(count(other.sql("SELECT count(DISTINCT owner) FROM nuthatch_log")), 1);
}
