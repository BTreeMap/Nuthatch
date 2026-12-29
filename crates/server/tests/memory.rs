//! What is in memory changes no answer, and stays within limit.
//!
//! `MEMORY_SECONDS`: how long to try. `MEMORY_SEED`: repeats a run. `MEMORY_MB`: larger server.

mod common;

use common::*;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn resident(pid: u32, which: &str) -> usize {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix(which)).unwrap();
    line.trim().split(' ').next().unwrap().parse::<usize>().unwrap() << 10
}

fn import(items: usize, note: usize) -> Value {
    let note = "x".repeat(note);
    let ciphers: Vec<_> = (0..items).map(|i| cipher(&format!("{i} {note}"))).collect();
    json!({"ciphers": ciphers, "folders": [], "folderRelationships": []})
}

struct Side {
    server: Server,
    keys: Vec<Passkey>,
    /// two devices of each of two accounts
    apps: Vec<App>,
    /// drawn by server, in order they came
    ids: Vec<String>,
}

impl Side {
    fn new(forgetful: &str) -> Side {
        let mut server = Server::new();
        server.env.push(("NUTHATCH_TEST_FORGETFUL", forgetful.to_owned()));
        server.boot();
        let keys: Vec<_> = ["a@example.org", "b@example.org"].map(|email| join(&server, email)).into();
        let apps = (0..4).map(|n| App::login(&server, &keys[n / 2], n as u32)).collect();
        Side { server, keys, apps, ids: Vec::new() }
    }

    fn id(&self, n: usize) -> &str {
        self.ids.get(n).map_or("00000000-0000-4000-8000-000000000000", |id| id)
    }

    /// Same on both sides: drawn ids by number, no times, no signatures.
    fn plain(&mut self, answer: Value) -> Value {
        match answer {
            Value::String(text) => {
                let hex = |b: u8| b.is_ascii_hexdigit();
                // Fixed ids are same text on both sides. Lists have no order: two new ones in a list would swap numbers.
                let fixed = text.starts_with("00000000-");
                if !fixed && text.len() == 36 && text.bytes().filter(|b| *b == b'-').count() == 4 {
                    let known = self.ids.iter().position(|id| *id == text);
                    let n = known.unwrap_or_else(|| {
                        self.ids.push(text);
                        self.ids.len() - 1
                    });
                    return json!(format!("id {n}"));
                }
                let time = text.len() == 24 && text.ends_with('Z') && hex(text.as_bytes()[0]);
                let link = text.contains("/files/") || text.contains("/attachment/");
                if time || link || text.len() > 60 { json!("varies") } else { json!(text) }
            }
            Value::Array(all) => {
                let mut all: Vec<_> = all.into_iter().map(|one| self.plain(one)).collect();
                all.sort_by_key(Value::to_string);
                all.into()
            }
            Value::Object(all) => {
                let plain = |(name, one): (String, Value)| match &*name {
                    "credentialId" => (name, json!("varies")),
                    _ => (name, self.plain(one)),
                };
                all.into_iter().map(plain).collect()
            }
            other => other,
        }
    }

    fn act(&mut self, what: usize, app: usize, [one, two]: [usize; 2], text: &str) -> (u16, Value) {
        let (id, other) = (self.id(one).to_owned(), self.id(two).to_owned());
        let cipher_path = format!("/api/ciphers/{id}");
        let revision = |app: &mut App, path: &str| {
            let now = app.call("GET", path, Value::Null);
            if now.status == 200 { now.json()["revisionDate"].clone() } else { Value::Null }
        };
        // both servers get same bytes
        let cipher = |text: &str| {
            let mut item = cipher(text);
            item["key"] = json!(text);
            item
        };
        let app = &mut self.apps[app];
        let null = Value::Null;
        let answer = match what {
            0..4 => app.call("POST", "/api/ciphers", cipher(text)),
            4..6 => app.call("GET", "/api/sync?excludeDomains=true", null),
            6 => app.call("GET", "/api/devices", null),
            7 => app.call("GET", "/api/webauthn", null),
            8 => app.call("POST", "/api/folders", json!({ "name": text })),
            9 => app.call("PUT", &format!("/api/folders/{id}"), json!({ "name": text })),
            10 => app.call("DELETE", &format!("/api/folders/{id}"), null),
            11..14 => {
                let mut new = cipher(text);
                new["lastKnownRevisionDate"] = revision(app, &cipher_path);
                new["folderId"] = json!(other);
                app.call("PUT", &cipher_path, new)
            }
            14 => {
                let mut old = cipher(text);
                old["lastKnownRevisionDate"] = json!("2020-01-01T00:00:00.000Z");
                app.call("PUT", &cipher_path, old)
            }
            15 => app.call("PUT", "/api/ciphers/move", json!({"ids": [id, other], "folderId": null})),
            16 => app.call("PUT", &format!("{cipher_path}/delete"), null),
            17 => app.call("PUT", &format!("{cipher_path}/restore"), null),
            18 => app.call("DELETE", &cipher_path, null),
            19 => app.call("PUT", "/api/accounts/avatar", json!({ "avatarColor": text })),
            20 => app.call("GET", &cipher_path, null),
            21 => {
                let about = json!({"key": "2.k|e|y", "fileName": text, "fileSize": 5});
                let told = app.call("POST", &format!("{cipher_path}/attachment/v2"), about);
                if told.status == 200 {
                    let file = told.json()["attachmentId"].as_str().unwrap().to_owned();
                    let sent = b"--b\r\nContent-Disposition: form-data; name=\"data\"; filename=\"f\"\r\n\r\nabcde\r\n--b--\r\n";
                    let bearer = format!("Bearer {}", app.token);
                    let head =
                        [("authorization", &*bearer), ("content-type", "multipart/form-data; boundary=b")];
                    let path = format!("{cipher_path}/attachment/{file}");
                    app.http.call("POST", &path, &head, sent).ok();
                    let shown = app.get(&path);
                    let link = shown["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap().to_owned();
                    assert_eq!(app.http.call("GET", &link, &[], b"").ok().body, b"abcde");
                }
                told
            }
            22 => {
                let refresh = [("grant_type", "refresh_token"), ("refresh_token", &*app.refresh.clone())];
                app.http.call("POST", "/identity/connect/token", &[], &form(&refresh))
            }
            23 => {
                let email = text.strip_prefix("2.").unwrap();
                let ask = json!({
                    "email": email, "deviceIdentifier": device_id(9), "publicKey": "key", "accessCode": "code", "type": 0,
                });
                let asked = app.http.call(
                    "POST",
                    "/api/auth-requests",
                    &[("device-type", "8")],
                    ask.to_string().as_bytes(),
                );
                if asked.status == 200 {
                    let rq = asked.json()["id"].as_str().unwrap().to_owned();
                    let look = format!("/api/auth-requests/{rq}/response?code=code");
                    let looked = app.http.call("GET", &look, &[], b"").ok().json();
                    let reply = json!({"key": "4.k", "requestApproved": two % 2 == 0, "deviceIdentifier": app.device});
                    let let_in = app.call("PUT", &format!("/api/auth-requests/{rq}"), reply).status;
                    let enter = form(&[
                        ("grant_type", "password"),
                        ("username", email),
                        ("password", "code"),
                        ("authRequest", &rq),
                        ("deviceIdentifier", &device_id(9)),
                        ("deviceType", "8"),
                    ]);
                    let entered = app.http.call("POST", "/identity/connect/token", &[], &enter);
                    return (entered.status, self.plain(json!([let_in, looked])));
                }
                asked
            }
            _ => app.call("DELETE", &format!("/api/devices/{}", device_id(9)), null),
        };
        let said = if answer.body.is_empty() { Value::Null } else { answer.json() };
        (answer.status, self.plain(said))
    }
}

fn differ(at: &str, a: &Value, b: &Value) -> Option<String> {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) if a.len() == b.len() => {
            a.iter().find_map(|(name, a)| differ(&format!("{at}.{name}"), a, b.get(name)?))
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            a.iter().zip(b).enumerate().find_map(|(i, (a, b))| differ(&format!("{at}[{i}]"), a, b))
        }
        _ => (a != b).then(|| format!("{at}: {a} against {b}")),
    }
}

/// One server forgets half of its users after every turn, other forgets nobody.
#[test]
fn answers_do_not_tell_who_was_in_memory() {
    let seed = std::env::var("MEMORY_SEED").map_or_else(
        |_| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64,
        |seed| seed.parse().unwrap(),
    );
    let (mut dice, mut sides) = (Dice(seed | 1), ["0", "1"].map(Side::new));
    let end = Instant::now() + Duration::from_secs(seconds());
    let mut n = 0;
    while Instant::now() < end {
        n += 1;
        let (what, app) = (dice.roll(25), dice.roll(4));
        let ids = [0; 2].map(|_| dice.roll(sides[0].ids.len() + 1));
        let text = match what {
            23 => ["2.a@example.org", "2.b@example.org", "2.nobody@example.org"][app / 2 + dice.roll(8) / 7]
                .to_owned(),
            _ => format!("2.{n}|x|y"),
        };
        let [steady, forgetful] = sides.each_mut().map(|side| side.act(what, app, ids, &text));
        let why = differ("", &steady.1, &forgetful.1);
        assert!(steady.0 == forgetful.0 && why.is_none(), "seed {seed}, request {n} of kind {what}: {why:?}");
        assert_eq!(sides[0].ids.len(), sides[1].ids.len(), "seed {seed}, request {n} of kind {what}");
    }
    for side in &mut sides {
        assert!(side.server.pid() > 0 && side.keys.len() == 2);
    }
    println!("{n} requests, {} ids", sides[0].ids.len());
}

fn seconds() -> u64 {
    std::env::var("MEMORY_SECONDS").map_or(5, |s| s.parse().unwrap())
}

/// By default least memory there can be. Vault fills up, is read back, changed whole and folded.
#[test]
fn a_full_vault_still_works() {
    let megabytes: usize = std::env::var("MEMORY_MB").map_or(192, |mb| mb.parse().unwrap());
    let mut s = Server::new();
    s.env.push(("NUTHATCH_MEMORY", megabytes.to_string()));
    s.boot();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    // nearly a quarter of vault: item counts as 12,300 bytes with what is around it
    let items = (megabytes / 8).min(256) * (1 << 20) / 4 / 12_900;
    let quarter = || import(items, 10_000);
    for _ in 0..4 {
        app.call("POST", "/api/ciphers/import", quarter()).ok();
    }
    let full = |answer: Answer| {
        assert_eq!((answer.status, answer.message().contains("vault is full")), (400, true));
    };
    full(app.call("POST", "/api/ciphers/import", quarter()));
    let ids = |app: &mut App| -> Vec<String> {
        let all = app.sync();
        all["ciphers"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap().to_owned()).collect()
    };
    let mut before = ids(&mut app);
    assert_eq!(before.len(), 4 * items);
    let large = || cipher(&"x".repeat(700_000));
    let last = loop {
        let made = app.call("POST", "/api/ciphers", large());
        if made.status != 200 {
            full(made);
            break before.last().unwrap().clone();
        }
        before.push(made.json()["id"].as_str().unwrap().to_owned());
    };
    // less in place of more is welcome
    let mut less = cipher("a");
    less["lastKnownRevisionDate"] = app.get(&format!("/api/ciphers/{last}"))["revisionDate"].clone();
    app.call("PUT", &format!("/api/ciphers/{last}"), less).ok();
    let made = app.call("POST", "/api/ciphers", large()).ok().json();
    let last = made["id"].as_str().unwrap().to_owned();
    full(app.call("POST", "/api/ciphers", large()));
    // and so is one byte more in place of all others
    let mut more = cipher(&"x".repeat(700_001));
    more["lastKnownRevisionDate"] = made["revisionDate"].clone();
    app.call("PUT", &format!("/api/ciphers/{last}"), more).ok();
    before.push(last);
    // passkeys count too
    let mut page = App::page(&s, &key);
    let options = page.call("POST", "/api/webauthn/options", Value::Null).ok().json();
    let mut second = new_passkey(&Passkey::new(key.user.clone()), &options["options"]);
    second["encryptedPrivateKey"] = json!(format!("2.{}|a|b", "x".repeat(700_000)));
    full(page.call("POST", "/api/webauthn", second));

    let first = |s: &Server| s.sql("SELECT min(version) FROM nuthatch_log")[0][0].clone();
    let old = first(&s);
    s.kill();
    s.boot();
    app.reconnect(&s);
    app.call("PUT", "/api/ciphers/delete", json!({"ids": before})).ok();
    eventually(|| first(&s) != old);
    before.sort();
    assert_eq!(ids(&mut app), before);
    let most = resident(s.pid(), "VmHWM:") >> 20;
    println!("most ever {most} MB");
    assert!(most <= megabytes, "{most} MB");
}

/// Else a fast app leaves more rows than there will ever be room for, and nobody opens that vault again.
#[test]
fn changes_wait_while_a_large_log_is_folded() {
    let mut s = Server::new();
    let relay = Relay::to(&s.database);
    s.env.extend([
        ("DATABASE_URL", relay.url.clone()),
        ("NUTHATCH_MEMORY", "192".to_owned()),
        // rows of whoever comes back would wait too
        ("NUTHATCH_TEST_FORGETFUL", "0".to_owned()),
    ]);
    s.boot();
    let [key, other] = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let (mut fast, mut other) = (App::login(&s, &key, 1), App::login(&s, &other, 1));
    relay.hold();
    // 24 MB for each vault, and half of that for rows that are not folded
    let mut saved = 0;
    loop {
        fast.send("POST", "/api/ciphers", &cipher(&format!("{saved}{}", "x".repeat(1 << 20))).to_string());
        // a hundred later ones are saved before it: it has to wait
        let waits = (0..100).all(|i| {
            other.call("POST", "/api/ciphers", cipher(&format!("{saved} {i}"))).ok();
            fast.http.waits()
        });
        if waits {
            break;
        }
        fast.http.read().unwrap().ok();
        saved += 1;
    }
    assert!((10..=13).contains(&saved), "{saved} MB");
    let start = Instant::now();
    relay.let_go();
    fast.http.read().unwrap().ok();
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}: only once it was tired of waiting",
        start.elapsed()
    );
    assert_eq!(fast.sync()["ciphers"].as_array().unwrap().len(), saved + 1);
}

#[test]
fn memory_stays_within_its_limit() {
    const MB: usize = 1 << 20;
    const USERS: usize = 10;
    let mut s = Server::new();
    s.env.push(("NUTHATCH_MEMORY", "192".to_owned()));
    s.boot();
    let keys: Vec<_> = (0..USERS).map(|i| join(&s, &format!("{i}@example.org"))).collect();
    let (busy, done, over) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicBool::new(false));
    // done, or refused for lack of room
    let settled = |answer: &Answer| match answer.status {
        200 => {
            done.fetch_add(1, Ordering::Relaxed);
            true
        }
        503 => {
            assert!(answer.message().contains("server is busy"), "{}", answer.message());
            busy.fetch_add(1, Ordering::Relaxed);
            false
        }
        status => panic!("{status}: {}", answer.message()),
    };
    let apps: Vec<_> = keys.iter().map(|key| App::login(&s, key, 1)).collect();
    let connect = |s: &Server, user: usize| apps[user % USERS].again(s);
    let whole = import(1000, 14_000);
    for user in 0..USERS {
        connect(&s, user).call("POST", "/api/ciphers/import", whole.clone()).ok();
    }
    println!(
        "after imports: {} MB, most {} MB",
        resident(s.pid(), "VmRSS:") / MB,
        resident(s.pid(), "VmHWM:") / MB
    );

    let end = Instant::now() + Duration::from_secs(seconds());
    let added = std::thread::scope(|scope| {
        let (s, all, over) = (&s, Ends(&over), &over);
        let (settled, connect) = (&settled, &connect);
        for n in 0..6 {
            scope.spawn(move || {
                let mut round = n;
                while !over.load(Ordering::Relaxed) {
                    let mut app = connect(s, round);
                    let answer = app.call("GET", "/api/sync", Value::Null);
                    if settled(&answer) {
                        assert!(answer.json()["ciphers"].as_array().unwrap().len() >= 1000);
                    }
                    round += 7;
                }
            });
        }
        // asks for as much, takes nothing
        for n in 0..2 {
            scope.spawn(move || {
                while !over.load(Ordering::Relaxed) {
                    let mut apps: Vec<_> = (0..4).map(|i| connect(s, n * 4 + i)).collect();
                    for app in &mut apps {
                        let bearer = format!("Bearer {}", app.token);
                        app.http.send("GET", "/api/sync", &[("authorization", &bearer)], b"").unwrap();
                    }
                    std::thread::sleep(Duration::from_millis(700));
                }
            });
        }
        let writers: Vec<_> = (0..2)
            .map(|n| {
                scope.spawn(move || {
                    let mut app = connect(s, n);
                    let (mut added, big) = (0, "x".repeat(400_000));
                    while !over.load(Ordering::Relaxed) {
                        let made = app.call("POST", "/api/ciphers", cipher(&big));
                        if settled(&made) {
                            added += 1;
                            let id = made.json()["id"].as_str().unwrap().to_owned();
                            if added > 5
                                && settled(&app.call("DELETE", &format!("/api/ciphers/{id}"), Value::Null))
                            {
                                added -= 1;
                            }
                        } else {
                            app = connect(s, n);
                        }
                    }
                    added
                })
            })
            .collect();
        let mut most = 0;
        while Instant::now() < end {
            most = most.max(resident(s.pid(), "VmRSS:"));
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(all);
        println!("most {} MB", most / MB);
        writers.into_iter().map(|writer| writer.join().unwrap()).collect::<Vec<usize>>()
    });
    println!(
        "{} done, {} refused, added {added:?}",
        done.load(Ordering::Relaxed),
        busy.load(Ordering::Relaxed)
    );
    let most = resident(s.pid(), "VmHWM:");
    println!("most ever {} MB", most / MB);
    for user in 0..USERS {
        let items = connect(&s, user).sync()["ciphers"].as_array().unwrap().len();
        assert_eq!(items, 1000 + added.get(user).copied().unwrap_or(0));
    }
    assert!(most <= 192 * MB, "{} MB", most / MB);
}

/// Two devices need one user by different names: by id, by address. Second read must not bring back rows from before first one's change.
#[test]
fn nobody_comes_back_older_than_they_left() {
    let mut s = Server::new();
    let relay = Relay::to(&s.database);
    s.env.extend([("DATABASE_URL", relay.url.clone()), ("NUTHATCH_TEST_FORGETFUL", "1".to_owned())]);
    s.boot();
    let keys = ["a@example.org", "b@example.org"].map(|email| join(&s, email));
    let [mut a, mut b] = [0, 1].map(|n| App::login(&s, &keys[n], 1));
    // each turn forgets every second user
    let forget = |s: &mut Server| (0..20).for_each(|_| s.pass(0));
    forget(&mut s);

    relay.hold();
    a.send("POST", "/api/ciphers", &cipher("new").to_string());
    eventually(|| relay.holds());
    let mut phone = Http::new(s.port);
    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "k", "accessCode": "c", "type": 0});
    phone.send("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).unwrap();
    // read together with whoever else is needed
    b.send("GET", "/api/sync", "");
    s.pass(0);
    // nothing is saved until that read is done
    let mut slow = database(&s.database);
    slow.run("BEGIN").unwrap();
    slow.run("LOCK TABLE nuthatch_log IN SHARE MODE").unwrap();
    relay.hold();
    eventually(|| relay.holds());
    slow.run("COMMIT").unwrap();
    a.http.read().unwrap().ok();
    forget(&mut s);
    relay.let_go();

    phone.read().unwrap().ok();
    b.http.read().unwrap().ok();
    assert_eq!(envelope(&a.sync()["ciphers"][0]), "new");
}
