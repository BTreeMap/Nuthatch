mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::*;
use nuthatch_core::crypto::{Key, random};
use nuthatch_core::token;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PART: usize = 8088;
const CHUNK: usize = 32 * PART;

fn noise(n: usize) -> Vec<u8> {
    let seed = random::<32>();
    // shows part that is lost, doubled or out of place
    (0..n.div_ceil(8))
        .flat_map(|i| (i as u64 ^ u64::from(seed[i % 32]) << 40).to_le_bytes())
        .take(n)
        .collect()
}

fn form(data: &[u8]) -> Vec<u8> {
    [
        &b"----BWMobileFormBoundary1\r\nContent-Disposition: form-data; name=\"data\"; filename=\"2.f|n|m\"\r\n\
           Content-Type: application/octet-stream\r\n\r\n"[..],
        data,
        b"\r\n----BWMobileFormBoundary1--\r\n",
    ]
    .concat()
}

const FORM: (&str, &str) = ("content-type", "multipart/form-data; boundary=--BWMobileFormBoundary1");

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn item(app: &mut App, name: &str) -> String {
    text(&app.call("POST", "/api/ciphers", cipher(name)).ok().json()["id"])
}

fn announce(app: &mut App, item: &str, size: usize) -> Value {
    let about =
        json!({"key": sealed(), "fileName": "2.f|n|m", "fileSize": size, "lastKnownRevisionDate": null});
    app.call("POST", &format!("/api/ciphers/{item}/attachment/v2"), about).ok().json()
}

fn send(app: &mut App, item: &str, file: &str, body: &[u8]) -> Answer {
    let bearer = format!("Bearer {}", app.token);
    let path = format!("/api/ciphers/{item}/attachment/{file}");
    app.http.call("POST", &path, &[("authorization", &bearer), FORM], body)
}

fn attach(app: &mut App, item: &str, data: &[u8]) -> String {
    let file = text(&announce(app, item, data.len())["attachmentId"]);
    send(app, item, &file, &form(data)).ok();
    file
}

fn link(app: &mut App, item: &str, file: &str) -> String {
    let url = text(&app.get(&format!("/api/ciphers/{item}/attachment/{file}"))["url"]);
    url.strip_prefix(ORIGIN).unwrap().to_owned()
}

fn fetch(app: &mut App, item: &str, file: &str) -> Vec<u8> {
    let link = link(app, item, file);
    // apps send no token here
    app.http.call("GET", &link, &[], b"").ok().body
}

fn attachments(app: &mut App, item: &str) -> Value {
    app.get(&format!("/api/ciphers/{item}"))["attachments"].clone()
}

#[track_caller]
fn start() -> (Server, Passkey, App) {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let app = App::login(&s, &key, 1);
    (s, key, app)
}

#[test]
fn a_file_comes_back_as_sent() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let mut parts = 0;
    let sizes = [0, 1, PART - 1, PART, PART + 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17, 5_000_000];
    let mut files = Vec::new();
    for size in sizes {
        let data = noise(size);
        let file = attach(&mut app, &item, &data);
        parts += size.div_ceil(PART);
        eventually(|| s.parts() == parts);
        assert!(fetch(&mut app, &item, &file) == data, "{size}");
        files.push((file, data));
    }
    // same order everywhere
    let shown = attachments(&mut app, &item);
    let order: Vec<_> = shown.as_array().unwrap().iter().map(|f| text(&f["id"])).collect();
    assert_eq!(order, files.iter().map(|f| f.0.clone()).collect::<Vec<_>>());
    assert_eq!(shown[9]["url"], format!("/api/ciphers/{item}/attachment/{}", files[9].0));
    assert_eq!(shown[9]["size"], "5000000");
    assert_eq!(shown[9]["sizeName"], "4.77 MB");
    assert_eq!(shown[9]["fileName"], "2.f|n|m");
    assert!(shown[9]["key"].is_string() && shown[9]["key"] != shown[8]["key"]);
    assert_eq!(app.sync()["ciphers"][0]["attachments"], shown);
    assert_eq!(app.get("/api/ciphers")["data"][0]["attachments"], shown);
    for (file, _) in files.drain(..9) {
        app.call("DELETE", &format!("/api/ciphers/{item}/attachment/{file}"), Value::Null).ok();
    }
    eventually(|| s.parts() == 5_000_000_usize.div_ceil(PART));
    assert!(fetch(&mut app, &item, &files[0].0) == files[0].1);
}

#[test]
fn an_app_can_go_on_with_what_it_was_told_before_the_upload() {
    let (s, key, mut app) = start();
    let item = item(&mut app, "a");
    let path = format!("/api/ciphers/{item}");
    // two versions of an item never share a second
    let told = announce(&mut app, &item, 5);
    assert_eq!(told["fileUploadType"], 0);
    let mut copy = told["cipherResponse"].clone();
    let file = text(&told["attachmentId"]);
    assert_eq!(copy["attachments"][0]["id"], json!(file));
    let early = app.call("GET", &format!("{path}/attachment/{file}"), Value::Null);
    assert_eq!((early.status, early.message().contains("still uploading")), (400, true));
    send(&mut app, &item, &file, &form(b"abcde")).ok();
    assert_eq!(app.get(&path), copy);
    // phones never ask again before they edit
    copy["data"] = blob("edited");
    copy["lastKnownRevisionDate"] = copy["revisionDate"].clone();
    copy["attachments2"] = json!({});
    let edited = app.call("PUT", &path, copy).ok().json();
    assert_eq!((&edited["data"], &edited["attachments"][0]["id"]), (&blob("edited"), &json!(file)));
    // marks keep it too
    app.call("PUT", &format!("{path}/delete"), Value::Null).ok();
    app.call("PUT", &format!("{path}/restore"), Value::Null).ok();
    assert_eq!(fetch(&mut app, &item, &file), b"abcde");
    assert_eq!(App::login(&s, &key, 2).sync()["ciphers"][0]["attachments"][0]["id"], json!(file));
    // iPhone app reads this
    let gone = app.call("DELETE", &format!("{path}/attachment/{file}"), Value::Null).ok().json();
    assert_eq!(gone["cipher"]["attachments"], Value::Null);
    assert_eq!(app.get(&path), gone["cipher"]);
}

/// Line drops between end of upload and its answer: Chrome then sends file again, and app takes a refusal for a failure and
/// deletes what is here.
#[test]
fn an_upload_that_comes_twice_is_done_once() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let data = noise(2 * CHUNK + 5);
    let file = text(&announce(&mut app, &item, data.len())["attachmentId"]);
    send(&mut app, &item, &file, &form(&data)).ok();
    let (sync, parts) = (app.sync(), s.parts());
    send(&mut app, &item, &file, &form(&data)).ok();
    assert_eq!((fetch(&mut app, &item, &file) == data, app.sync(), s.parts()), (true, sync, parts));
}

#[test]
fn contents_go_with_what_they_belong_to() {
    let (s, _, mut app) = start();
    let (one, two, three) = (item(&mut app, "1"), item(&mut app, "2"), item(&mut app, "3"));
    let data = noise(3 * PART);
    let file = attach(&mut app, &one, &data);
    let kept = link(&mut app, &one, &file);
    attach(&mut app, &one, &data);
    attach(&mut app, &two, &data);
    attach(&mut app, &three, &data);
    eventually(|| s.parts() == 12);
    app.call("DELETE", &format!("/api/ciphers/{one}"), Value::Null).ok();
    eventually(|| s.parts() == 6);
    assert_eq!(app.http.call("GET", &kept, &[], b"").status, 404);
    app.call("DELETE", "/api/ciphers", json!({"ids": [two]})).ok();
    eventually(|| s.parts() == 3);
    assert_eq!(app.sync()["ciphers"].as_array().unwrap().len(), 1);
    app.call("DELETE", &format!("/api/ciphers/{three}"), Value::Null).ok();
    eventually(|| s.parts() == 0);
}

#[test]
fn files_survive_a_kill_and_leftovers_do_not() {
    let (mut s, _, mut app) = start();
    let item = item(&mut app, "a");
    let data = noise(2 * CHUNK + 5);
    let file = attach(&mut app, &item, &data);
    let begun = text(&announce(&mut app, &item, 3 * CHUNK)["attachmentId"]);
    let bearer = format!("Bearer {}", app.token);
    let body = form(&noise(3 * CHUNK));
    let head = format!(
        "POST /api/ciphers/{item}/attachment/{begun} HTTP/1.1\r\nauthorization: {bearer}\r\n{}: {}\r\ncontent-length: {}\r\n\r\n",
        FORM.0,
        FORM.1,
        body.len()
    );
    let mut half = Http::new(s.port);
    half.stream.write_all(&[head.as_bytes(), &body[..2 * CHUNK]].concat()).unwrap();
    let whole = data.len().div_ceil(PART);
    eventually(|| s.parts() == whole + 32);
    s.kill();
    // as if server stopped between dropping file and deleting contents
    s.sql("INSERT INTO nuthatch_file SELECT owner, uuidv4(), 0, 'x' FROM nuthatch_address");
    s.boot();
    app.reconnect(&s);
    assert_eq!(s.parts(), whole + 33);
    eventually(|| {
        app.sync();
        s.parts() == whole
    });
    assert!(fetch(&mut app, &item, &file) == data);
    let early = app.call("GET", &format!("/api/ciphers/{item}/attachment/{begun}"), Value::Null);
    assert_eq!(early.status, 400);
    send(&mut app, &item, &begun, &body).ok();
    assert!(form(&fetch(&mut app, &item, &begun)) == body);
}

#[test]
fn leftovers_go_though_a_change_comes_first() {
    let (mut s, _, mut app) = start();
    s.sql(
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS \
         'BEGIN PERFORM pg_sleep(0.2); RETURN NEW; END'",
    );
    s.sql("CREATE TRIGGER slow BEFORE INSERT ON nuthatch_log FOR EACH ROW EXECUTE FUNCTION slow()");
    s.kill();
    s.sql("INSERT INTO nuthatch_file SELECT owner, uuidv4(), 0, 'x' FROM nuthatch_address");
    s.boot();
    app.reconnect(&s);
    item(&mut app, "a");
    eventually(|| s.parts() == 0);
}

#[test]
fn a_file_outlives_a_deletion_that_is_not_saved() {
    let s = Server::steady().may_say(&LOST);
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let item = item(&mut app, "a");
    let data = noise(CHUNK + 5);
    for path in ["attachment", ""] {
        let file = attach(&mut app, &item, &data);
        let path = format!("/api/ciphers/{item}/{path}/{file}");
        let path = path.split("//").next().unwrap();
        s.asleep(|| {
            app.send("DELETE", path, "");
            disconnect(&s, IDLE);
            eventually(|| connections(&s).is_empty());
        });
        let answer = app.http.read().unwrap();
        assert_eq!((answer.status, answer.message().contains("could not save")), (503, true));
        // this deletion is saved, and erased behind the other
        let next = attach(&mut app, &item, &data);
        app.call("DELETE", &format!("/api/ciphers/{item}/attachment/{next}"), Value::Null).ok();
        eventually(|| s.sql(&format!("SELECT FROM nuthatch_file WHERE file = '{next}'")).is_empty());
        assert!(fetch(&mut app, &item, &file) == data);
        app.call("DELETE", &format!("/api/ciphers/{item}/attachment/{file}"), Value::Null).ok();
        eventually(|| s.parts() == 0);
    }
}

#[test]
fn an_upload_whose_end_is_not_saved_can_be_repeated_at_once() {
    let (s, _, mut app) = start();
    let s = s.may_say(&["the disk is full"]);
    let item = item(&mut app, "a");
    let data = noise(PART + 5);
    let file = text(&announce(&mut app, &item, data.len())["attachmentId"]);
    s.sql("CREATE SEQUENCE saves");
    s.sql(
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
         'BEGIN IF nextval(''saves'') = 1 THEN RAISE EXCEPTION ''the disk is full''; END IF; RETURN NEW; END'",
    );
    s.sql("CREATE TRIGGER refuse BEFORE INSERT ON nuthatch_log FOR EACH ROW EXECUTE FUNCTION refuse()");
    let bearer = format!("Bearer {}", app.token);
    let path = format!("/api/ciphers/{item}/attachment/{file}");
    // second is there before first is answered
    for _ in 0..2 {
        app.http.send("POST", &path, &[("authorization", &bearer), FORM], &form(&data)).unwrap();
    }
    assert_eq!(app.http.read().unwrap().status, 503);
    app.http.read().unwrap().ok();
    assert!(fetch(&mut app, &item, &file) == data);
    assert_eq!(s.parts(), 2);
}

#[test]
fn attachments_have_five_gigabytes() {
    let (_s, _, mut app) = start();
    let item = item(&mut app, "a");
    let largest = (100 << 20) + (64 << 10);
    // announced ones count too
    let files: Vec<_> = (0..51).map(|_| text(&announce(&mut app, &item, largest)["attachmentId"])).collect();
    let about = json!({"key": null, "fileName": "2.f|n|m", "fileSize": largest});
    let add = format!("/api/ciphers/{item}/attachment/v2");
    let refused = app.call("POST", &add, about.clone());
    assert_eq!((refused.status, refused.message().contains("5 GB in total")), (400, true));
    app.call("DELETE", &format!("/api/ciphers/{item}/attachment/{}", files[0]), Value::Null).ok();
    app.call("POST", &add, about).ok();
}

#[test]
fn an_upload_cut_off_leaves_nothing_and_can_be_repeated() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let data = noise(4 * CHUNK);
    let file = text(&announce(&mut app, &item, data.len())["attachmentId"]);
    let bearer = format!("Bearer {}", app.token);
    let body = form(&data);
    for _ in 0..5 {
        let mut half = Http::new(s.port);
        let head = format!(
            "POST /api/ciphers/{item}/attachment/{file} HTTP/1.1\r\nauthorization: {bearer}\r\n{}: {}\r\ncontent-length: {}\r\n\r\n",
            FORM.0,
            FORM.1,
            body.len()
        );
        half.stream.write_all(&[head.as_bytes(), &body[..3 * CHUNK]].concat()).unwrap();
        eventually(|| s.parts() == 64);
        // second one at same time harms nothing
        assert_eq!(send(&mut app, &item, &file, &form(b"other")).status, 400);
        eventually(|| s.parts() == 64);
        drop(half);
        eventually(|| s.parts() == 0);
    }
    send(&mut app, &item, &file, &body).ok();
    assert!(fetch(&mut app, &item, &file) == data);
    // what is here stays
    send(&mut app, &item, &file, &form(b"other")).ok();
    assert!(fetch(&mut app, &item, &file) == data);
}

/// App sends faster than PostgreSQL takes: it has to wait, or whole file would be in memory.
#[test]
fn an_upload_waits_for_a_slow_database() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let data = noise(40 << 20);
    let file = text(&announce(&mut app, &item, data.len())["attachmentId"]);
    let mut slow = database(&s.database);
    slow.run("BEGIN").unwrap();
    slow.run("LOCK TABLE nuthatch_file IN EXCLUSIVE MODE").unwrap();

    let body = form(&data);
    let head = format!(
        "POST /api/ciphers/{item}/attachment/{file} HTTP/1.1\r\nauthorization: Bearer {}\r\n{}: {}\r\ncontent-length: {}\r\n\r\n",
        app.token,
        FORM.0,
        FORM.1,
        body.len()
    );
    let mut http = Http::new(s.port);
    http.stream.write_all(head.as_bytes()).unwrap();
    http.stream.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut sent = 0;
    while let Ok(n @ 1..) = http.stream.write(&body[sent..]) {
        sent += n;
    }
    // what kernel holds on both sides
    assert!(sent < 20 << 20, "{sent} bytes");
    app.call("POST", "/api/ciphers", cipher("meanwhile")).ok();

    slow.run("COMMIT").unwrap();
    http.stream.set_write_timeout(None).unwrap();
    http.stream.write_all(&body[sent..]).unwrap();
    http.read().unwrap().ok();
    assert!(fetch(&mut app, &item, &file) == data);
}

/// Of all its threads, in hundredths of a second.
fn work(s: &Server) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", s.pid())).unwrap();
    let after_name = stat.rsplit_once(')').unwrap().1;
    after_name.split_whitespace().skip(11).take(2).map(|n| n.parse::<u64>().unwrap()).sum()
}

/// Kernel would say again and again that there is more to read, or room to write.
#[test]
fn whoever_waits_takes_no_processor_time() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let data = form(&noise(20 << 20));
    let file = attach(&mut app, &item, &data);
    let link = link(&mut app, &item, &file);
    let next = text(&announce(&mut app, &item, data.len())["attachmentId"]);
    let mut slow = database(&s.database);
    slow.run("BEGIN").unwrap();
    slow.run("LOCK TABLE nuthatch_file, nuthatch_log IN EXCLUSIVE MODE").unwrap();

    let mut deaf = Http::new(s.port);
    deaf.send("GET", &link, &[], b"").unwrap();
    let head = |path: &str, kind: &str, size: usize| {
        format!(
            "POST {path} HTTP/1.1\r\nauthorization: Bearer {}\r\ncontent-type: {kind}\r\ncontent-length: {size}\r\n\r\n",
            app.token
        )
    };
    let save = cipher("b").to_string();
    let asks = [
        // uploads faster than PostgreSQL takes it
        head(&format!("/api/ciphers/{item}/attachment/{next}"), FORM.1, data.len()),
        // asks for more before its item is saved
        head("/api/ciphers", "application/json", save.len()) + &save,
    ];
    let _busy = asks.map(|ask| {
        let mut http = Http::new(s.port);
        http.stream.write_all(ask.as_bytes()).unwrap();
        http.stream.set_write_timeout(Some(Duration::from_millis(200))).unwrap();
        while let Ok(1..) = http.stream.write(&data) {}
        http
    });

    let before = work(&s);
    std::thread::sleep(Duration::from_secs(1));
    let after = work(&s);
    assert!(after - before < 20, "{} of 100", after - before);
}

/// File or frame would come after the error, as if it were next answer.
#[test]
fn nothing_follows_an_answer_that_could_not_be_saved() {
    let mut s = Server::start().may_say(&["the disk is full"]);
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let item = item(&mut app, "a");
    let file = attach(&mut app, &item, &noise(3 * CHUNK));
    let link = link(&mut app, &item, &file);
    refuse(&s, app.sync()["profile"]["id"].as_str().unwrap());
    let mut slow = database(&s.database);
    slow.run("BEGIN").unwrap();
    slow.run("LOCK TABLE nuthatch_log IN EXCLUSIVE MODE").unwrap();
    app.send("POST", "/api/ciphers", &cipher("b").to_string());
    // both would show what is not saved yet
    let hub = format!("/notifications/hub?access_token={}", app.token);
    let upgrade = [
        ("upgrade", "websocket"),
        ("connection", "upgrade"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ];
    let mut others = [(&link, &[][..]), (&hub, &upgrade[..])].map(|(path, headers)| {
        let mut http = Http::new(s.port);
        http.send("GET", path, headers, b"").unwrap();
        http
    });
    s.pass(0);
    assert!(others.iter_mut().all(Http::waits));
    slow.run("COMMIT").unwrap();
    for http in &mut others {
        let answer = http.read().unwrap();
        assert_eq!((answer.status, answer.head.contains("\r\nconnection: close\r\n")), (503, true));
        assert!(http.ends());
    }
}

/// Server finds connections by place, and next one gets a place that is free.
#[test]
fn a_chunk_that_comes_late_goes_to_nobody_else() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let (large, small) = (noise(80 * CHUNK), noise(CHUNK));
    let [first, second] = [&large, &small].map(|data| {
        let file = attach(&mut app, &item, data);
        link(&mut app, &item, &file)
    });
    let mut gone = Http::new(s.port);
    gone.send("GET", &first, &[], b"").unwrap();
    gone.stream.peek(&mut [0]).unwrap();
    let mut slow = database(&s.database);
    slow.run("BEGIN").unwrap();
    slow.run("LOCK TABLE nuthatch_file IN ACCESS EXCLUSIVE MODE").unwrap();
    // takes some, until server asks for more
    let waits = format!("SELECT FROM pg_stat_activity WHERE datname = current_database() AND {WAITING}");
    eventually(|| {
        gone.stream.read_exact(&mut [0; 10_000]).unwrap();
        s.sql(&waits).len() == 1
    });
    // with something left to read = reset: server sees that at once
    drop(gone);
    for _ in 0..2 {
        app.get("/api/accounts/revision-date");
    }
    let mut next = Http::new(s.port);
    next.send("GET", &second, &[], b"").unwrap();
    app.get("/api/accounts/revision-date");
    slow.run("COMMIT").unwrap();
    assert!(next.read().unwrap().ok().body == small);
}

#[test]
fn an_item_deleted_during_an_upload_takes_it_along() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let body = form(&noise(3 * CHUNK));
    let file = text(&announce(&mut app, &item, body.len())["attachmentId"]);
    let mut half = Http::new(s.port);
    let head = format!(
        "POST /api/ciphers/{item}/attachment/{file} HTTP/1.1\r\nauthorization: Bearer {}\r\n{}: {}\r\ncontent-length: {}\r\n\r\n",
        app.token,
        FORM.0,
        FORM.1,
        body.len()
    );
    half.stream.write_all(&[head.as_bytes(), &body[..2 * CHUNK]].concat()).unwrap();
    eventually(|| s.parts() == 32);
    app.call("DELETE", &format!("/api/ciphers/{item}"), Value::Null).ok();
    eventually(|| s.parts() == 0);
    half.stream.write_all(&body[2 * CHUNK..]).unwrap();
    assert_eq!(half.read().unwrap().status, 404);
    eventually(|| s.parts() == 0);
}

#[test]
fn nobody_reaches_the_files_of_others() {
    let (s, _, mut app) = start();
    let mine = item(&mut app, "a");
    let file = attach(&mut app, &mine, b"secret");
    let key = join(&s, "b@example.org");
    let mut other = App::login(&s, &key, 2);
    let theirs = item(&mut other, "d");
    for item in [&mine, &theirs] {
        let path = format!("/api/ciphers/{item}/attachment/{file}");
        assert_eq!(other.call("GET", &path, Value::Null).status, 404);
        // as if it was gone already
        other.call("DELETE", &path, Value::Null);
        assert_eq!(send(&mut other, item, &file, &form(b"x")).status, 404);
    }
    let about = json!({"key": "2.k|e|y", "fileName": "2.f|n|m", "fileSize": 1});
    assert_eq!(other.call("POST", &format!("/api/ciphers/{mine}/attachment/v2"), about).status, 404);
    assert_eq!(attachments(&mut app, &mine).as_array().unwrap().len(), 1);

    // link = one file, one user, for a while
    let good = link(&mut app, &mine, &file);
    assert_eq!(other.http.call("GET", &good, &[], b"").ok().body, b"secret");
    let sealed = B64.decode(good.strip_prefix("/files/").unwrap()).unwrap();
    for at in [0, 1, 20, 40, 45, 60, 88] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert_eq!(
            other.http.call("GET", &format!("/files/{}", B64.encode(bad)), &[], b"").status,
            404,
            "{at}"
        );
    }
    let signer = Key::derive(SECRET.as_bytes(), "nuthatch 2026-12-22 links to files");
    let (uid, id, until) = token::open_link(&signer, &sealed).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    assert!((now + 240_000..=now + 300_000).contains(&until));
    let mut follow = |uid, id, until| {
        let link = B64.encode(token::link(&signer, uid, id, until));
        other.http.call("GET", &format!("/files/{link}"), &[], b"").status
    };
    assert_eq!(follow(uid, id, now + 9999), 200);
    assert_eq!(follow(uid, id, now - 1), 404);
    assert_eq!(follow(uid ^ 1, id, now + 9999), 404);
    assert_eq!(follow(uid, id ^ 1, now + 9999), 404);
}

#[test]
fn bad_uploads_are_refused_and_the_connection_goes_on() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let path = format!("/api/ciphers/{item}/attachment/v2");
    let about = |size: Value| json!({"key": null, "fileName": "2.f|n|m", "fileSize": size});
    let large = app.call("POST", &path, about(json!(110 << 20)));
    assert_eq!((large.status, &*large.message()), (400, "This file is too large. The limit is 100 MB."));
    for bad in [json!(-1), json!("x"), json!(null), json!(1.5)] {
        assert_eq!(app.call("POST", &path, about(bad)).status, 400);
    }
    // Android sends size in quotes
    let file = text(&app.call("POST", &path, about(json!("5"))).ok().json()["attachmentId"]);
    let good = form(b"abcde");
    for bad in [&b""[..], b"--x", &good[..good.len() - 6], &good[2..], &good[good.len() - 30..]] {
        assert_eq!(send(&mut app, &item, &file, bad).status, 400);
    }
    let nowhere = device_id(99);
    assert_eq!(send(&mut app, &item, &nowhere, &form(&noise(2_000_000))).status, 404);
    assert_eq!(send(&mut app, &nowhere, &file, &good).status, 404);
    send(&mut app, &item, &file, &good).ok();
    assert_eq!(fetch(&mut app, &item, &file), b"abcde");
    eventually(|| s.parts() == 1);
    let unknown =
        Http::new(s.port).call("POST", &format!("/api/ciphers/{item}/attachment/{file}"), &[FORM], &good);
    assert_eq!(unknown.status, 503);
}

#[test]
fn requests_behind_a_file_are_answered_in_order() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let data = noise(CHUNK + 100);
    let first = attach(&mut app, &item, &data);
    let link = link(&mut app, &item, &first);
    let second = text(&announce(&mut app, &item, 5)["attachmentId"]);
    let bearer = format!("Bearer {}", app.token);
    let signed: [(&str, &str); 2] = [("authorization", &bearer), FORM];
    let mut http = Http::new(s.port);
    for _ in 0..2 {
        http.send("GET", &link, &[], b"").unwrap();
    }
    http.send("POST", &format!("/api/ciphers/{item}/attachment/{second}"), &signed, &form(b"abcde")).unwrap();
    http.send("GET", "/api/config", &[], b"").unwrap();
    http.send("GET", &link, &[], b"").unwrap();
    assert!(http.read().unwrap().ok().body == data);
    assert!(http.read().unwrap().ok().body == data);
    assert!(http.read().unwrap().ok().body.is_empty());
    assert_eq!(http.read().unwrap().ok().json()["object"], "config");
    assert!(http.read().unwrap().ok().body == data);
}

#[test]
fn a_database_that_refuses_a_file_ends_only_that_upload() {
    let (s, _, mut app) = start();
    let s = s.may_say(&["an attachment could not be saved or read. PostgreSQL: no space"]);
    let item = item(&mut app, "a");
    let body = form(&noise(4 * CHUNK));
    s.sql("CREATE FUNCTION full_disk() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'no space' USING ERRCODE = '53100'; END $$");
    s.sql("CREATE TRIGGER full_disk BEFORE INSERT ON nuthatch_file FOR EACH ROW WHEN (NEW.part = 70) EXECUTE FUNCTION full_disk()");
    let file = text(&announce(&mut app, &item, body.len())["attachmentId"]);
    let refused = send(&mut app, &item, &file, &body);
    assert_eq!(
        (refused.status, &*refused.message()),
        (500, "The server could not save this file. Try again.")
    );
    eventually(|| s.parts() == 0);
    s.sql("DROP TRIGGER full_disk ON nuthatch_file");
    send(&mut app, &item, &file, &body).ok();
    assert!(form(&fetch(&mut app, &item, &file)) == body);
    // lost contents are reported, not sent short
    s.sql("DELETE FROM nuthatch_file WHERE part = 100");
    let link = link(&mut app, &item, &file);
    app.http.send("GET", &link, &[], b"").unwrap();
    assert!(app.http.read().is_err());
    s.sql("DELETE FROM nuthatch_file");
    app.reconnect(&s);
    let missing = app.http.call("GET", &link, &[], b"");
    assert_eq!((missing.status, &*missing.message()), (404, "This file is missing on the server."));
}

/// MB at most, ever.
fn peak(s: &Server) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{}/status", s.pid())).unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap();
    line.trim().trim_end_matches(" kB").parse::<u64>().unwrap() / 1024
}

#[test]
fn large_files_take_little_memory_and_hold_up_nobody() {
    let (s, _, mut app) = start();
    let item = item(&mut app, "a");
    let before = peak(&s);
    let data = noise(60 << 20);
    let file = attach(&mut app, &item, &data);
    // apps that ask and do not read
    let mut idle: Vec<Http> = (0..8)
        .map(|_| {
            let link = link(&mut app, &item, &file);
            let mut http = Http::new(s.port);
            http.send("GET", &link, &[], b"").unwrap();
            http.stream.peek(&mut [0]).unwrap();
            http
        })
        .collect();
    // if server waited for one of them, it would wait forever
    app.call("POST", "/api/ciphers", cipher("d")).ok();
    let slow = &mut idle[3].stream;
    let mut got = Vec::new();
    let mut piece = [0; 20_000];
    while !got.ends_with(&data[data.len() - 64..]) {
        let n = slow.read(&mut piece).unwrap();
        got.extend_from_slice(&piece[..n]);
    }
    assert!(got.ends_with(&data));
    let grown = peak(&s) - before;
    assert!(grown < 24, "{grown} MB");
}

#[test]
fn other_devices_are_told_once_a_file_is_whole() {
    let (s, key, mut app) = start();
    let item = item(&mut app, "a");
    let other = App::login(&s, &key, 2);
    let mut socket = listen(&s, &other);
    socket.hears();
    let file = text(&announce(&mut app, &item, 5)["attachmentId"]);
    assert!(socket.heard().is_empty());
    send(&mut app, &item, &file, &form(b"abcde")).ok();
    let told = socket.heard();
    assert!(told.len() == 1 && told[0].windows(36).any(|w| w == item.as_bytes()), "{told:?}");
}
