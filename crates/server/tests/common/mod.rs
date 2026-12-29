//! `DATABASE_URL` names PostgreSQL 18 whose user may create databases.
#![allow(dead_code, reason = "each test file uses a part")]

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
pub use nuthatch_postgres::{Row, Session, Target};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const ORIGIN: &str = "https://vault.example.org";
/// as Chrome names it
pub const EXTENSION: &str = "chrome-extension://nngceckbapebfimnlniiiahkandclblb";
pub const SECRET: &str = "a secret for tests only, 32 characters or more";

/// xorshift64
pub struct Dice(pub u64);

impl Dice {
    pub fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % sides.max(1)
    }

    pub fn one<'a, T>(&mut self, of: &'a [T]) -> Option<&'a T> {
        of.get(self.roll(of.len()))
    }
}

/// Longer than anything takes on busy machine: only what never comes takes this long.
pub const LATE: Duration = Duration::from_secs(60);

static NEXT: AtomicU32 = AtomicU32::new(0);

fn url(name: &str) -> String {
    let given = std::env::var("DATABASE_URL").expect("DATABASE_URL names a PostgreSQL 18 for tests");
    let (server, _) = given.rsplit_once('/').unwrap();
    format!("{server}/{name}")
}

pub fn database(name: &str) -> Session {
    Session::open(&Target::parse(&url(name)).unwrap(), &[]).unwrap()
}

pub fn copy(from: &mut Session, to: &Server, which: &str) {
    let mut to = database(&to.database);
    for (table, columns, places) in [
        ("log", "owner, version, body", "$1, $2, $3"),
        ("address", "email, owner", "$1, $2"),
        ("file", "owner, file, part, data", "$1, $2, $3, $4"),
    ] {
        to.run("DEALLOCATE ALL").unwrap();
        to.prepare("put", &format!("INSERT INTO nuthatch_{table} VALUES ({places})")).unwrap();
        for row in from.run(&format!("SELECT {columns} FROM nuthatch_{table} {which}")).unwrap() {
            let values: Vec<[&[u8]; 1]> = row.iter().map(|v| [&v[..]]).collect();
            to.ask("put", &values.iter().map(|v| &v[..]).collect::<Vec<_>>()).unwrap();
        }
        to.send().unwrap();
        to.wait().unwrap().unwrap();
    }
}

pub struct Process {
    child: Child,
    /// locked by nobody: tests share server between threads
    said: Mutex<Receiver<String>>,
}

impl Process {
    /// Empty: it has ended.
    #[track_caller]
    pub fn line(&mut self) -> String {
        match self.said.get_mut().unwrap().recv_timeout(LATE) {
            Err(RecvTimeoutError::Timeout) => {
                self.child.kill().unwrap();
                panic!("the server says nothing");
            }
            line => line.unwrap_or_default(),
        }
    }
}

#[track_caller]
pub fn eventually(mut done: impl FnMut() -> bool) {
    let late = Instant::now() + LATE;
    while !done() {
        assert!(Instant::now() < late, "not after {LATE:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub const IDLE: &str = "state <> 'active'";
pub const WAITING: &str = "wait_event_type = 'Lock'";

/// Those idle, or waiting for somebody's lock.
pub fn disconnect(s: &Server, which: &str) -> usize {
    s.sql(&format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() \
         AND application_name = 'nuthatch' AND pid <> pg_backend_pid() AND {which}"
    ))
    .len()
}

/// Nothing that this account changes is saved.
pub fn refuse(s: &Server, owner: &str) {
    s.sql("CREATE OR REPLACE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the disk is full''; END'");
    s.sql(&format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON nuthatch_log FOR EACH ROW WHEN (NEW.owner = '{owner}') \
         EXECUTE FUNCTION refuse()"
    ));
}

/// By process in PostgreSQL.
pub fn connections(s: &Server) -> Vec<Row> {
    s.sql(
        "SELECT pid FROM pg_stat_activity WHERE datname = current_database() \
         AND application_name = 'nuthatch' AND pid <> pg_backend_pid()",
    )
}

/// Of a lost session, attachments too.
pub const LOST: [&str; 3] = [
    "is lost, and requests wait for it",
    "an attachment could not be saved or read. PostgreSQL: terminating connection",
    "connected to",
];

/// Dropped = threads hear that test is over. Else they keep a failed test from ending.
pub struct Ends<'a>(pub &'a AtomicBool);

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Server gives lists in any order.
pub fn ordered(mut answer: Value) -> Value {
    if let Value::Object(all) = &mut answer {
        for list in all.values_mut().filter_map(Value::as_array_mut) {
            list.sort_by_key(|one| one["id"].as_str().unwrap_or_default().to_owned());
        }
    }
    answer
}

pub struct Server {
    process: Option<Process>,
    pub database: String,
    pub port: u16,
    pub env: Vec<(&'static str, String)>,
    pub said: String,
    /// Any other line fails test.
    known: Vec<&'static str>,
    /// seconds, and file that says so
    ahead: u64,
    clock: std::path::PathBuf,
}

impl Server {
    pub fn start() -> Server {
        let mut s = Server::new();
        s.boot();
        s
    }

    /// Drops nobody from memory by itself: for tests that change rows behind its back.
    pub fn steady() -> Server {
        let mut s = Server::new();
        s.env.push(("NUTHATCH_TEST_FORGETFUL", "0".to_owned()));
        s.boot();
        s
    }

    /// For test that makes trouble.
    pub fn may_say(mut self, what: &[&'static str]) -> Server {
        self.known.extend(what);
        self
    }

    pub fn parts(&self) -> usize {
        self.sql("SELECT FROM nuthatch_file").len()
    }

    /// Not started.
    pub fn on(database: String) -> Server {
        let clock = std::env::temp_dir().join(format!("{database}.clock"));
        Server {
            process: None,
            database,
            port: 0,
            env: Vec::new(),
            said: String::new(),
            known: Vec::new(),
            ahead: 0,
            clock,
        }
    }

    /// Not started.
    pub fn new() -> Server {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let database = format!("nuthatch_test_{}_{n}", std::process::id());
        self::database("postgres").run(&format!("CREATE DATABASE {database}")).unwrap();
        Server::on(database)
    }

    fn command(database: &str) -> Command {
        // another build, to compare two
        let binary = std::env::var("NUTHATCH").unwrap_or(env!("CARGO_BIN_EXE_nuthatch").into());
        let mut c = Command::new(binary);
        c.env("NUTHATCH_ORIGIN", ORIGIN)
            .env("NUTHATCH_SERVER_SECRET", SECRET)
            .env("DATABASE_URL", url(database));
        c
    }

    pub fn spawn(&self) -> Process {
        let mut child = Self::command(&self.database)
            .arg("serve")
            // it takes free port and says which
            .env("NUTHATCH_LISTEN", "127.0.0.1:0")
            .env("NUTHATCH_TEST_CLOCK", &self.clock)
            .envs(self.env.iter().cloned())
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let (tell, said) = channel();
        std::thread::spawn(move || lines.map_while(Result::ok).try_for_each(|line| tell.send(line + "\n")));
        Process { child, said: Mutex::new(said) }
    }

    /// Process is server once it says where it listens. Err: its last words.
    #[track_caller]
    pub fn adopt(&mut self, mut process: Process) -> Result<(), String> {
        let mut said = String::new();
        loop {
            let line = process.line();
            if line.is_empty() {
                process.child.wait().unwrap();
                return Err(said);
            }
            if line.starts_with("nuthatch ") {
                let (_, port) = line.split_once(" on 127.0.0.1:").unwrap();
                self.port = port.split(',').next().unwrap().parse().unwrap();
                self.process = Some(process);
                self.said = said;
                return Ok(());
            }
            said += &line;
        }
    }

    pub fn try_boot(&mut self) -> Result<(), String> {
        let process = self.spawn();
        self.adopt(process)
    }

    pub fn boot(&mut self) {
        self.try_boot().unwrap();
    }

    /// What happens in `during` it all finds at once, in that order.
    pub fn asleep(&self, during: impl FnOnce()) {
        let signal = |name: &str| {
            assert!(Command::new("kill").args([name, &self.pid().to_string()]).status().unwrap().success());
        };
        // epoll keeps what it last reported at front of its list: ends there with nothing left from database
        Http::new(self.port).call("GET", "/alive", &[], b"");
        signal("-STOP");
        during();
        signal("-CONT");
    }

    pub fn pid(&self) -> u32 {
        self.process.as_ref().unwrap().child.id()
    }

    #[track_caller]
    pub fn line(&mut self) -> String {
        self.process.as_mut().unwrap().line()
    }

    #[track_caller]
    pub fn says(&mut self, what: &str) -> String {
        loop {
            let line = self.line();
            assert!(!line.is_empty(), "it ended and never said: {what}");
            if line.contains(what) {
                return line;
            }
            self.accept(&line);
        }
    }

    /// Server sees it when next request wakes it.
    pub fn jump(&mut self, seconds: u64) {
        self.ahead += seconds;
        let next = self.clock.with_extension("next");
        std::fs::write(&next, self.ahead.to_string()).unwrap();
        std::fs::rename(&next, &self.clock).unwrap();
    }

    /// Returns once server has done all that is due by then.
    pub fn pass(&mut self, seconds: u64) {
        self.jump(seconds);
        // first answer may leave before end of its turn
        let mut http = Http::new(self.port);
        for _ in 0..2 {
            http.call("GET", "/api/alive", &[], b"").ok();
        }
    }

    #[track_caller]
    fn accept(&self, line: &str) {
        let known = self.known.iter().any(|known| line.contains(known));
        assert!(known || std::thread::panicking(), "the server said: {line}");
    }

    #[track_caller]
    pub fn kill(&mut self) {
        if let Some(Process { mut child, said }) = self.process.take() {
            child.kill().unwrap();
            child.wait().unwrap();
            said.into_inner().unwrap().iter().for_each(|line| self.accept(&line));
        }
    }

    pub fn command_line(&self, args: &[&str]) -> std::process::Output {
        Self::command(&self.database).args(args).output().unwrap()
    }

    /// Invitation and address in it.
    pub fn invite(&self, email: &str) -> (String, String) {
        let out = self.command_line(&["invite", email]);
        let said = String::from_utf8(out.stdout).unwrap();
        let link = said.trim().strip_prefix(ORIGIN).and_then(|l| l.strip_prefix("/#")).unwrap();
        let mut fields = form_urlencoded::parse(link.as_bytes()).map(|(_, value)| value.into_owned());
        (fields.next().unwrap(), fields.next().unwrap())
    }

    pub fn sql(&self, sql: &str) -> Vec<Row> {
        database(&self.database).run(sql).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_file(&self.clock);
        let _ = database("postgres").run(&format!("DROP DATABASE {} WITH (FORCE)", self.database));
    }
}

/// Between server and PostgreSQL. Hangs up, or holds back rows of users, when told to.
pub struct Relay {
    pub url: String,
    orders: Arc<Orders>,
}

struct Orders {
    cut: AtomicU8,
    /// answers with rows: how many came, how many may go on
    came: AtomicUsize,
    may: AtomicUsize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// PostgreSQL never hears of save
    Before = 1,
    /// server never hears that it is saved
    After = 2,
}

impl Relay {
    pub fn to(database: &str) -> Relay {
        let given = url(database);
        let (user, rest) = given.split_once('@').unwrap();
        let (place, _) = rest.split_once('/').unwrap();
        let place = place.to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let orders = Arc::new(Orders {
            cut: AtomicU8::new(0),
            came: AtomicUsize::new(0),
            may: AtomicUsize::new(usize::MAX),
        });
        let shared = orders.clone();
        std::thread::spawn(move || {
            for server in listener.incoming() {
                let (server, postgres) = (server.unwrap(), TcpStream::connect(&place).unwrap());
                let ways = [(&server, &postgres), (&postgres, &server)]
                    .map(|(from, to)| (from.try_clone().unwrap(), to.try_clone().unwrap()));
                let asked = Arc::new(AtomicBool::new(false));
                for (saves, (from, to)) in [true, false].into_iter().zip(ways) {
                    let (orders, asked) = (shared.clone(), asked.clone());
                    std::thread::spawn(move || carry(saves, from, to, &orders, &asked));
                }
            }
        });
        Relay { url: format!("{user}@127.0.0.1:{port}/{database}"), orders }
    }

    pub fn cut(&self, when: Cut) {
        self.orders.cut.store(when as u8, Ordering::SeqCst);
    }

    /// Next rows wait here, those that wait already go on.
    pub fn hold(&self) {
        self.orders.may.store(self.orders.came.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    pub fn holds(&self) -> bool {
        self.orders.came.load(Ordering::SeqCst) > self.orders.may.load(Ordering::SeqCst)
    }

    pub fn let_go(&self) {
        self.orders.may.store(usize::MAX, Ordering::SeqCst);
    }
}

/// `asked`: next answer on this connection has rows.
fn carry(saves: bool, mut from: TcpStream, mut to: TcpStream, orders: &Orders, asked: &AtomicBool) {
    const SAVED: u8 = 3;
    let cut = &orders.cut;
    let mut chunk = [0; 65536];
    while let Ok(n) = from.read(&mut chunk)
        && n > 0
    {
        let when = cut.load(Ordering::SeqCst);
        let runs = |statement: &[u8]| saves && chunk[..n].windows(statement.len()).any(|w| w == statement);
        let save = runs(b"\0append\0");
        if runs(b"\0load\0") {
            asked.store(true, Ordering::SeqCst);
        } else if !saves && asked.swap(false, Ordering::SeqCst) {
            let number = orders.came.fetch_add(1, Ordering::SeqCst) + 1;
            eventually(|| number <= orders.may.load(Ordering::SeqCst));
        }
        if save && when == Cut::Before as u8 || !saves && when == SAVED {
            cut.store(0, Ordering::SeqCst);
            break;
        }
        if save && when == Cut::After as u8 {
            cut.store(SAVED, Ordering::SeqCst);
        }
        if to.write_all(&chunk[..n]).is_err() {
            break;
        }
    }
    let _ = (from.shutdown(Shutdown::Both), to.shutdown(Shutdown::Both));
}

pub struct Answer {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, String::from_utf8_lossy(&self.body)))
    }

    #[track_caller]
    pub fn ok(self) -> Self {
        assert_eq!(self.status, 200, "{}", String::from_utf8_lossy(&self.body));
        self
    }

    pub fn message(&self) -> String {
        self.json()["message"].as_str().unwrap().to_owned()
    }
}

fn has(text: &[u8], word: &[u8]) -> bool {
    text.windows(word.len()).any(|w| w == word)
}

/// Who waits for an answer.
#[derive(Clone, Copy, Default)]
struct Asks {
    /// account page: keeps no vault
    page: bool,
    renewal: bool,
}

impl Asks {
    fn of(path: &str, headers: &[(&str, &str)], body: &[u8]) -> Asks {
        let token = headers.iter().find(|(name, _)| *name == "authorization").map(|(_, value)| *value);
        let sealed = token.or(path.split_once("access_token=").map(|(_, token)| token)).unwrap_or_default();
        // first byte says what kind of token it is
        let sealed = B64.decode(sealed.rsplit(['.', ' ']).next().unwrap()).unwrap_or_default();
        let renewal = path == "/identity/connect/token"
            && form_urlencoded::parse(body)
                .any(|field| field == ("grant_type".into(), "refresh_token".into()));
        Asks { page: sealed.first() == Some(&5), renewal }
    }

    /// Apps delete their vault on 401, on 403, and on this word when they renew their token. No test may see one of these
    /// where no session was ended: `App::renew` says who was told.
    #[track_caller]
    fn accept(self, answer: &Answer) {
        let ends = match answer.status {
            200 => return,
            401 => !self.page,
            403 => true,
            _ => !self.renewal && has(&answer.body, b"invalid_grant"),
        };
        assert!(!ends, "an app deletes its vault on this: {} {}", answer.status, answer.message());
    }
}

pub struct Http {
    pub stream: TcpStream,
    buf: Vec<u8>,
    asked: VecDeque<Asks>,
}

impl Http {
    pub fn new(port: u16) -> Http {
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(LATE)).unwrap();
        Http { stream, buf: Vec::new(), asked: VecDeque::new() }
    }

    pub fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut text = format!(
            "{method} {path} HTTP/1.1\r\nhost: vault.example.org\r\nbitwarden-client-version: 2026.12.0\r\ncontent-length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            text += &format!("{k}: {v}\r\n");
        }
        self.asked.push_back(Asks::of(path, headers, body));
        self.stream.write_all(&[text.as_bytes(), b"\r\n", body].concat())
    }

    #[track_caller]
    pub fn read(&mut self) -> std::io::Result<Answer> {
        let head = loop {
            if let Some(at) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            self.fill()?;
        };
        let text = String::from_utf8(self.buf[..head].to_vec()).unwrap();
        let length: usize = text
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().unwrap());
        while self.buf.len() < head + length {
            self.fill()?;
        }
        let body = self.buf[head..head + length].to_vec();
        self.buf.drain(..head + length);
        let answer = Answer { status: text[9..12].parse().unwrap(), head: text, body };
        if answer.status != 100 {
            self.asked.pop_front().unwrap_or_default().accept(&answer);
        }
        Ok(answer)
    }

    pub fn fill(&mut self) -> std::io::Result<()> {
        let mut chunk = [0; 65536];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    return Ok(());
                }
                // another test's program ended: with timeout set, system does not go on by itself
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    pub fn is_over(&mut self) -> bool {
        self.stream.set_nonblocking(true).unwrap();
        let why = loop {
            if let Err(e) = self.fill() {
                break e.kind();
            }
        };
        self.stream.set_nonblocking(false).unwrap();
        why != ErrorKind::WouldBlock
    }

    /// Server hangs up, and says nothing more.
    pub fn ends(&mut self) -> bool {
        let why = loop {
            if let Err(e) = self.fill() {
                break e.kind();
            }
        };
        self.buf.is_empty() && why == ErrorKind::UnexpectedEof
    }

    /// No answer yet.
    pub fn waits(&mut self) -> bool {
        !self.is_over() && self.buf.is_empty()
    }

    /// Kind, contents. None: server hung up.
    pub fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            if self.buf.len() >= 2 {
                let (head, len) = match self.buf[1] {
                    126 if self.buf.len() < 4 => (4, 0),
                    126 => (4, usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]))),
                    n => (2, usize::from(n)),
                };
                // server masks nothing, and writes length in fewest bytes
                assert!(self.buf[1] <= 126 && (head == 2 || self.buf.len() < 4 || len > 125));
                if self.buf.len() >= head + len {
                    let (kind, body) = (self.buf[0] & 15, self.buf[head..head + len].to_vec());
                    self.buf.drain(..head + len);
                    return Some((kind, body));
                }
            }
            match self.fill() {
                Ok(()) => {}
                Err(e) if matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset) => {
                    return None;
                }
                Err(e) => panic!("no frame comes: {e}"),
            }
        }
    }

    #[track_caller]
    pub fn hears(&mut self) -> Vec<u8> {
        loop {
            match self.frame() {
                // SignalR's own ping
                Some((2, body)) if body != b"\x02\x91\x06" => return body,
                Some(_) => {}
                None => panic!("the server hung up"),
            }
        }
    }

    /// All until now, without guess how long one takes: server writes news of an answered request before pong. Second ping: turn that read first is over.
    pub fn heard(&mut self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        for _ in 0..2 {
            // it may have hung up
            let _ = self.stream.write_all(b"\x89\x80\0\0\0\0");
            loop {
                match self.frame() {
                    Some((2, body)) if body != b"\x02\x91\x06" => all.push(body),
                    Some((10, _)) => break,
                    Some(_) => {}
                    None => return all,
                }
            }
        }
        all
    }

    pub fn call(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        self.send(method, path, headers, body).unwrap();
        self.read().unwrap()
    }
}

enum Pair {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rs256(rsa::KeyPair),
}

impl Pair {
    /// `SubjectPublicKeyInfo`, as browsers give it
    fn public(&self) -> PublicKeyX509Der<'static> {
        match self {
            Pair::Es256(pair) => pair.public_key().as_der(),
            Pair::Ed25519(pair) => pair.public_key().as_der(),
            Pair::Rs256(pair) => pair.public_key().as_der(),
        }
        .unwrap()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let random = SystemRandom::new();
        match self {
            Pair::Es256(pair) => pair.sign(&random, message).unwrap().as_ref().to_vec(),
            Pair::Ed25519(pair) => pair.sign(message).as_ref().to_vec(),
            Pair::Rs256(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &random, message, &mut signature).unwrap();
                signature
            }
        }
    }
}

pub struct Passkey {
    pair: Pair,
    /// what browser calls its kind
    pub alg: i64,
    pub id: Vec<u8>,
    pub user: Vec<u8>,
    pub flags: u8,
}

impl Passkey {
    pub fn new(user: Vec<u8>) -> Passkey {
        Passkey::of(-7, user)
    }

    pub fn of(alg: i64, user: Vec<u8>) -> Passkey {
        let pair = match alg {
            -7 => Pair::Es256(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()),
            -8 => Pair::Ed25519(Ed25519KeyPair::generate().unwrap()),
            -257 => Pair::Rs256(rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap()),
            _ => panic!("no test key of kind {alg}"),
        };
        let id = digest(&SHA256, pair.public().as_ref()).as_ref()[..20].to_vec();
        Passkey { pair, alg, id, user, flags: 5 }
    }

    fn auth(&self, rp: &str, flags: u8) -> Vec<u8> {
        [digest(&SHA256, rp.as_bytes()).as_ref(), &[flags, 0, 0, 0, 0]].concat()
    }

    fn client(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
            .to_string()
            .into()
    }

    /// `origin`: where browser says this is
    pub fn register_at(&self, options: &Value, origin: &str) -> Value {
        let mut auth = self.auth(options["rp"]["id"].as_str().unwrap(), self.flags | 64);
        auth.extend([0; 16]);
        auth.extend((self.id.len() as u16).to_be_bytes());
        auth.extend(&self.id);
        json!({
            "authenticatorData": B64.encode(auth),
            "clientDataJSON": B64.encode(Self::client("webauthn.create", options["challenge"].as_str().unwrap(), origin)),
            "publicKey": B64.encode(self.pair.public().as_ref()),
            "publicKeyAlgorithm": self.alg,
        })
    }

    pub fn assert_at(&self, options: &Value, origin: &str) -> Value {
        // challenge must be newer than last one answered
        std::thread::sleep(std::time::Duration::from_millis(2));
        let auth = self.auth(options["rpId"].as_str().unwrap(), self.flags);
        let client = Self::client("webauthn.get", options["challenge"].as_str().unwrap(), origin);
        let signed = [&auth, digest(&SHA256, &client).as_ref()].concat();
        json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": B64.encode(auth),
                "clientDataJSON": B64.encode(client),
                "signature": B64.encode(self.pair.sign(&signed)),
                "userHandle": B64.encode(&self.user),
            },
        })
    }
}

pub fn form(fields: &[(&str, &str)]) -> Vec<u8> {
    form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish().into_bytes()
}

/// Bitwarden's three, page's own two.
pub fn wrapped() -> Value {
    json!({
        "encryptedUserKey": "4.dXNlcg==", "encryptedPublicKey": "2.cHVi|a|b", "encryptedPrivateKey": "2.cHJp|a|b",
        "wrappedAccountKey": "1.YWNjb3VudA==", "wrappedPasskeyKey": "1.cGFzc2tleQ==",
    })
}

fn merge(mut a: Value, b: Value) -> Value {
    a.as_object_mut().unwrap().extend(b.as_object().unwrap().clone());
    a
}

pub fn new_passkey(key: &Passkey, options: &Value) -> Value {
    merge(json!({"registration": key.register_at(options, ORIGIN), "name": "Key"}), wrapped())
}

pub fn account_keys() -> Value {
    json!({
        "publicKeyEncryptionKeyPair": {"wrappedPrivateKey": "7.cHJpdg==", "publicKey": "cHVi", "signedPublicKey": "c3Bi"},
        "signatureKeyPair": {"wrappedSigningKey": "7.c2ln", "verifyingKey": "dmVy"},
        "securityState": {"securityState": "c3Rh", "securityVersion": 2},
    })
}

pub fn keys() -> Value {
    json!({"userKeyId": "a1b2", "accountKeys": account_keys()})
}

/// What app does when its access token has run out.
#[derive(Debug, PartialEq, Eq)]
pub enum Renewal {
    Renewed,
    /// signs out and deletes its vault
    Ended,
    /// keeps its vault and asks again later
    Unknown,
}

pub struct App {
    pub http: Http,
    pub device: String,
    pub token: String,
    pub refresh: String,
    pub login: Value,
}

pub fn device_id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

/// New account.
pub fn join(s: &Server, email: &str) -> Passkey {
    let mut http = Http::new(s.port);
    let (invite, email) = s.invite(email);
    let body = json!({"invite": invite, "email": email}).to_string();
    let options = http.call("POST", "/api/join/options", &[], body.as_bytes()).ok().json();
    let key = Passkey::new(B64.decode(options["options"]["user"]["id"].as_str().unwrap()).unwrap());
    let body = json!({
        "invite": invite, "email": email, "keys": keys(),
        "passkey": new_passkey(&key, &options["options"]),
    });
    http.call("POST", "/api/join", &[], body.to_string().as_bytes()).ok();
    key
}

pub fn login_body(key: &Passkey, options: &Value, device: &str, kind: &str) -> Vec<u8> {
    login_body_at(key, options, device, kind, EXTENSION)
}

pub fn login_body_at(key: &Passkey, options: &Value, device: &str, kind: &str, origin: &str) -> Vec<u8> {
    form(&[
        ("grant_type", "webauthn"),
        ("scope", "api offline_access"),
        ("client_id", "browser"),
        ("deviceType", kind),
        ("deviceIdentifier", device),
        ("deviceName", "chrome"),
        ("token", options["token"].as_str().unwrap()),
        ("deviceResponse", &key.assert_at(&options["options"], origin).to_string()),
    ])
}

impl App {
    pub fn login(s: &Server, key: &Passkey, n: u32) -> App {
        App::login_as(s, key, n, "2")
    }

    /// kind: 0 Android, 1 iOS, 2 Chrome extension
    pub fn login_as(s: &Server, key: &Passkey, n: u32, kind: &str) -> App {
        let mut http = Http::new(s.port);
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        let body = login_body(key, &options, &device_id(n), kind);
        let login = http.call("POST", "/identity/connect/token", &[], &body).ok().json();
        App::from(http, login, n)
    }

    /// Account page.
    pub fn page(s: &Server, key: &Passkey) -> App {
        let mut http = Http::new(s.port);
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        let answer = key.assert_at(&options["options"], ORIGIN).to_string();
        let body = form(&[("grant_type", "webauthn"), ("client_id", "web"), ("deviceResponse", &answer)]);
        let login = http.call("POST", "/identity/connect/token", &[], &body).ok().json();
        assert_eq!(login.get("refresh_token"), None);
        App {
            http,
            device: String::new(),
            token: login["access_token"].as_str().unwrap().into(),
            refresh: String::new(),
            login,
        }
    }

    pub fn from(http: Http, login: Value, n: u32) -> App {
        App {
            http,
            device: device_id(n),
            token: login["access_token"].as_str().unwrap().into(),
            refresh: login["refresh_token"].as_str().unwrap().into(),
            login,
        }
    }

    pub fn call(&mut self, method: &str, path: &str, body: Value) -> Answer {
        self.try_call(method, path, body).unwrap()
    }

    pub fn try_call(&mut self, method: &str, path: &str, body: Value) -> std::io::Result<Answer> {
        let bearer = format!("Bearer {}", self.token);
        let body = if body.is_null() { String::new() } else { body.to_string() };
        self.http.send(method, path, &[("authorization", &bearer)], body.as_bytes())?;
        self.http.read()
    }

    pub fn send(&mut self, method: &str, path: &str, body: &str) {
        let bearer = format!("Bearer {}", self.token);
        self.http.send(method, path, &[("authorization", &bearer)], body.as_bytes()).unwrap();
    }

    pub fn get(&mut self, path: &str) -> Value {
        self.call("GET", path, Value::Null).ok().json()
    }

    pub fn sync(&mut self) -> Value {
        ordered(self.get("/api/sync?excludeDomains=true"))
    }

    /// Same device, new connection.
    pub fn again(&self, s: &Server) -> App {
        let (device, token, refresh) = (self.device.clone(), self.token.clone(), self.refresh.clone());
        App { http: Http::new(s.port), device, token, refresh, login: Value::Null }
    }

    pub fn reconnect(&mut self, s: &Server) {
        self.http = Http::new(s.port);
    }

    #[track_caller]
    pub fn renew(&mut self) -> Renewal {
        self.ask_renewal();
        self.renewal()
    }

    pub fn ask_renewal(&mut self) {
        let ask =
            [("grant_type", "refresh_token"), ("client_id", "browser"), ("refresh_token", &*self.refresh)];
        self.http.send("POST", "/identity/connect/token", &[], &form(&ask)).unwrap();
    }

    #[track_caller]
    pub fn renewal(&mut self) -> Renewal {
        let answer = self.http.read().unwrap();
        let told = answer.json();
        match (answer.status, told["error"].as_str()) {
            (200, None) => {
                self.token = told["access_token"].as_str().unwrap().to_owned();
                Renewal::Renewed
            }
            (400, Some("invalid_grant")) => Renewal::Ended,
            (503, _) => Renewal::Unknown,
            _ => panic!("{} {told}", answer.status),
        }
    }
}

/// Never same twice: app seals each item with fresh randomness.
pub fn sealed() -> String {
    static LAST: AtomicU32 = AtomicU32::new(0);
    format!("2.{:08}|b|c", LAST.fetch_add(1, Ordering::Relaxed))
}

/// Whole item as one text that only apps can open.
pub fn blob(envelope: &str) -> Value {
    json!(json!({"format_version": 1, "wrapped_cek": "2.c|e|k", "envelope": envelope}).to_string())
}

pub fn envelope(item: &Value) -> String {
    let blob: Value = serde_json::from_str(item["data"].as_str().unwrap()).unwrap();
    blob["envelope"].as_str().unwrap().to_owned()
}

pub fn cipher(envelope: &str) -> Value {
    json!({
        "type": 1, "encryptedFor": "x", "folderId": null, "organizationId": null, "name": null, "notes": null,
        "favorite": false, "reprompt": 0, "key": sealed(), "data": blob(envelope), "lastKnownRevisionDate": null,
    })
}

pub fn listen(s: &Server, app: &App) -> Http {
    let mut socket = connect(s, &format!("hub?access_token={}", app.token));
    greet(&mut socket);
    socket
}

pub fn connect(s: &Server, hub: &str) -> Http {
    use std::io::Write;
    let mut socket = Http::new(s.port);
    let hello =
        "upgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let get = format!("GET /notifications/{hub} HTTP/1.1\r\n{hello}\r\n");
    socket.stream.write_all(get.as_bytes()).unwrap();
    assert_eq!(socket.read().unwrap().status, 101);
    socket
}

/// What update is about, by apps' numbers. MessagePack: four letters, then number.
pub fn topic(frame: &[u8]) -> u8 {
    frame[frame.windows(4).position(|w| w == b"Type").unwrap() + 4]
}

pub const SIGNED_OUT: u8 = 11;

/// One frame, mask zero.
pub fn greet(socket: &mut Http) {
    use std::io::Write;
    socket.stream.write_all(b"\x81\x83\0\0\0\0{}\x1e").unwrap();
}
