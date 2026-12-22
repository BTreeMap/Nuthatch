//! Server CPU per request, next to the least this machine allows.
//!
//! The floor is a bare `epoll` loop that answers every read with the bytes the server sent, and for a
//! change first commits as many bytes to the same PostgreSQL. Same system calls, no other work: the gap
//! is what Nuthatch adds. A shared machine only adds time, so each number is the best of several rounds,
//! server and floor taking turns. `DATABASE_URL` names the database, as for the tests.
//!
//! ```bash
//! cargo bench                  # all scenarios
//! cargo bench -- sync 5        # scenarios with "sync" in the name, five rounds
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use rustix::buffer::spare_capacity;
use rustix::event::epoll;
use rustix::net::{RecvFlags, SendFlags, recv, send};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

struct Scenario {
    name: &'static str,
    /// one per connection
    requests: Vec<Vec<u8>>,
    /// bytes one answer adds to the log; zero for reads
    logged: usize,
}

fn raw(method: &str, path: &str, token: &str, body: &Value) -> Vec<u8> {
    let body = if body.is_null() { String::new() } else { body.to_string() };
    // what a browser behind a proxy sends
    format!(
        "{method} {path} HTTP/1.1\r\nHost: vault.example.org\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36\r\n\
         Accept: application/json\r\nAccept-Encoding: gzip, br\r\nAuthorization: Bearer {token}\r\nBitwarden-Client-Name: browser\r\n\
         Bitwarden-Client-Version: 2026.10.1\r\nCdn-Loop: cloudflare; loops=1\r\nCf-Connecting-Ip: 2001:db8::1\r\nCf-Ray: 9a1b2c3d4e5f6071-YYZ\r\n\
         Cf-Visitor: {{\"scheme\":\"https\"}}\r\nContent-Type: application/json; charset=utf-8\r\nDevice-Type: 2\r\nX-Forwarded-For: 2001:db8::1\r\n\
         X-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Nanoseconds a thread has run.
fn cpu(task: &str) -> u64 {
    let text = std::fs::read_to_string(format!("/proc/{task}/schedstat")).unwrap();
    text.split(' ').next().unwrap().parse().unwrap()
}

/// Sends, one request in flight per connection, for the given time. Returns answers and their latencies.
fn drive(port: u16, requests: &[Vec<u8>], time: Duration) -> (u64, Vec<u64>) {
    let stop = Arc::new(AtomicBool::new(false));
    let threads: Vec<_> = requests
        .iter()
        .cloned()
        .map(|request| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_nodelay(true).unwrap();
                let mut buf = vec![0; 4 << 20];
                s.write_all(&request).unwrap();
                let length = whole(&mut s, &mut buf);
                let mut took = Vec::new();
                while !stop.load(Relaxed) {
                    let start = Instant::now();
                    s.write_all(&request).unwrap();
                    s.read_exact(&mut buf[..length]).unwrap();
                    took.push(start.elapsed().as_nanos() as u64);
                    assert_eq!(&buf[..12], b"HTTP/1.1 200");
                }
                took
            })
        })
        .collect();
    std::thread::sleep(time);
    stop.store(true, Relaxed);
    let mut all: Vec<u64> = threads.into_iter().flat_map(|t| t.join().unwrap()).collect();
    all.sort_unstable();
    (all.len() as u64, all)
}

/// Reads one response and returns its size.
fn whole(s: &mut TcpStream, buf: &mut [u8]) -> usize {
    let mut n = 0;
    loop {
        n += s.read(&mut buf[n..]).unwrap();
        let text = String::from_utf8_lossy(&buf[..n.min(1024)]);
        let Some(head) = text.find("\r\n\r\n") else { continue };
        let line = text.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap();
        let total = head + 4 + line.trim().parse::<usize>().unwrap();
        if n == total {
            return total;
        }
    }
}

fn capture(port: u16, request: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(request).unwrap();
    let mut buf = vec![0; 4 << 20];
    let n = whole(&mut s, &mut buf);
    buf[..n].to_vec()
}

struct Floor {
    port: u16,
    task: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn floor(database: &str, request: usize, answer: Vec<u8>, logged: usize) -> Floor {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (task, stop) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let log = (logged > 0).then(|| {
        let mut db = common::database(database);
        db.rows("CREATE TABLE IF NOT EXISTS floor (at bigserial PRIMARY KEY, block bytea STORAGE EXTERNAL NOT NULL)")
            .unwrap();
        db.prepare("append", "INSERT INTO floor (block) VALUES ($1)").unwrap();
        db
    });
    let (t, s) = (task.clone(), stop.clone());
    std::thread::spawn(move || {
        t.store(rustix::thread::gettid().as_raw_nonzero().get() as u64, Relaxed);
        bare(&listener, &s, request, &answer, log, logged);
    });
    while task.load(Relaxed) == 0 {
        std::thread::yield_now();
    }
    Floor { port, task, stop }
}

fn bare(
    listener: &TcpListener,
    stop: &AtomicBool,
    request: usize,
    answer: &[u8],
    mut log: Option<pg::Pg>,
    logged: usize,
) {
    let block = vec![1; logged];
    listener.set_nonblocking(true).unwrap();
    let poll = epoll::create(epoll::CreateFlags::empty()).unwrap();
    epoll::add(&poll, listener, epoll::EventData::new_u64(u64::MAX), epoll::EventFlags::IN).unwrap();
    let mut conns: Vec<(TcpStream, Vec<u8>)> = Vec::new();
    let mut events = Vec::with_capacity(256);
    while !stop.load(Relaxed) {
        events.clear();
        epoll::wait(&poll, spare_capacity(&mut events), None).unwrap();
        let mut ready = Vec::new();
        for e in &events {
            if e.data.u64() == u64::MAX {
                let Ok((s, _)) = listener.accept() else { continue };
                s.set_nodelay(true).unwrap();
                s.set_nonblocking(true).unwrap();
                epoll::add(&poll, &s, epoll::EventData::new_u64(conns.len() as u64), epoll::EventFlags::IN)
                    .unwrap();
                conns.push((s, Vec::with_capacity(65536)));
                continue;
            }
            let i = e.data.u64() as usize;
            let (s, buf) = &mut conns[i];
            match recv(&*s, spare_capacity(buf), RecvFlags::empty()) {
                Ok((0, _)) | Err(_) => epoll::delete(&poll, &*s).unwrap(),
                Ok(_) if buf.len() == request => {
                    buf.clear();
                    ready.push(i);
                }
                Ok(_) => {}
            }
        }
        if let Some(db) = log.as_mut().filter(|_| !ready.is_empty()) {
            db.bind("append", &[&vec![&block[..]; ready.len()]]).unwrap();
            db.sync().unwrap();
            db.finish().unwrap();
        }
        for i in ready {
            let mut sent = 0;
            while sent < answer.len() {
                match send(&conns[i].0, &answer[sent..], SendFlags::NOSIGNAL) {
                    Ok(n) => sent += n,
                    Err(_) => std::thread::yield_now(),
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with("--")).collect();
    let only = args.first().cloned().unwrap_or_default();
    let rounds: usize = args.get(1).map_or(4, |n| n.parse().unwrap());

    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    // 500 logins of about 1 KB, as a large personal vault
    let note = "x".repeat(400);
    let ciphers: Vec<_> = (0..500).map(|i| cipher(&format!("2.{i}|{note}|{note}"))).collect();
    let import = json!({"ciphers": ciphers, "folders": [], "folderRelationships": []});
    app.call("POST", "/api/ciphers/import", import).ok();
    let sync = app.sync();
    let paths: Vec<String> = sync["ciphers"].as_array().unwrap()[..64]
        .iter()
        .map(|c| format!("/api/ciphers/{}/partial", c["id"].as_str().unwrap()))
        .collect();

    let get = |path: &str| raw("GET", path, &app.token, &Value::Null);
    let favorite = |path: &String| raw("PUT", path, &app.token, &json!({"folderId": null, "favorite": true}));
    let refresh =
        form(&[("grant_type", "refresh_token"), ("client_id", "browser"), ("refresh_token", &app.refresh)]);
    let refresh = [
        format!(
            "POST /identity/connect/token HTTP/1.1\r\nHost: vault.example.org\r\nContent-Length: {}\r\n\r\n",
            refresh.len()
        )
        .as_bytes(),
        &refresh,
    ]
    .concat();
    let logged = 64 + 3 + 4 * 16 + 8 + 46 + 1100;
    let scenarios = [
        Scenario { name: "revision date", requests: vec![get("/api/accounts/revision-date"); 8], logged: 0 },
        Scenario { name: "refresh token", requests: vec![refresh; 8], logged: 0 },
        Scenario {
            name: "sync, 500 items",
            requests: vec![get("/api/sync?excludeDomains=true"); 4],
            logged: 0,
        },
        Scenario { name: "change an item", requests: paths[..1].iter().map(favorite).collect(), logged },
        Scenario { name: "change, 64 at once", requests: paths.iter().map(favorite).collect(), logged },
    ];

    println!(
        "{:<20} {:>8} {:>8} {:>8} {:>7}   {:>9} {:>9} {:>9}",
        "CPU per request, µs", "server", "floor", "over", "ratio", "p50 µs", "p99 µs", "floor p50"
    );
    for sc in scenarios.iter().filter(|sc| sc.name.contains(&only)) {
        let answer = capture(s.port, &sc.requests[0]);
        let floor = floor(&s.database, sc.requests[0].len(), answer, sc.logged);
        let measure = |port: u16, task: String| {
            let before = cpu(&task);
            let (n, took) = drive(port, &sc.requests, Duration::from_millis(1500));
            ((cpu(&task) - before) as f64 / n as f64 / 1000.0, took)
        };
        let (mut ours, mut bare) = ((f64::MAX, Vec::new()), (f64::MAX, Vec::new()));
        for _ in 0..rounds {
            let one = measure(s.port, format!("{}", s.pid()));
            let two = measure(floor.port, format!("self/task/{}", floor.task.load(Relaxed)));
            for (best, new) in [(&mut ours, one), (&mut bare, two)] {
                if new.0 < best.0 {
                    *best = new;
                }
            }
        }
        floor.stop.store(true, Relaxed);
        drop(TcpStream::connect(("127.0.0.1", floor.port)));
        let at = |took: &[u64], q: usize| took[took.len() * q / 100] as f64 / 1000.0;
        println!(
            "{:<20} {:>8.1} {:>8.1} {:>8.1} {:>7.2}   {:>9.0} {:>9.0} {:>9.0}",
            sc.name,
            ours.0,
            bare.0,
            ours.0 - bare.0,
            ours.0 / bare.0,
            at(&ours.1, 50),
            at(&ours.1, 99),
            at(&bare.1, 50)
        );
    }
}
