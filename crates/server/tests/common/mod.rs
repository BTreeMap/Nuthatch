//! A server process with a database of its own, an app, and a passkey, all as small as the tests need.
//!
//! `DATABASE_URL` names a PostgreSQL 18 whose user may create databases.
#![allow(dead_code, reason = "each test file uses a part")]

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::time::{Duration, Instant};

#[path = "../../src/pg.rs"]
pub mod pg;

pub const ORIGIN: &str = "https://vault.example.org";
pub const SECRET: &str = "a secret for tests only, 32 characters or more";

/// Longer than anything takes on a busy machine: only what never comes takes this long.
pub const LATE: Duration = Duration::from_secs(60);

static NEXT: AtomicU32 = AtomicU32::new(0);

/// The databases' server, by its database `name`.
fn url(name: &str) -> String {
    let given = std::env::var("DATABASE_URL").expect("DATABASE_URL names a PostgreSQL 18 for tests");
    let (server, _) = given.rsplit_once('/').unwrap();
    format!("{server}/{name}")
}

pub fn database(name: &str) -> pg::Pg {
    pg::Pg::connect(&pg::Target::parse(&url(name)).unwrap()).unwrap()
}

/// Copies the tables' rows, those that `which` names.
pub fn copy(from: &mut pg::Pg, to: &Server, which: &str) {
    let mut to = database(&to.database);
    for (table, columns, places) in [
        ("log", "owner, version, body", "$1, $2, $3"),
        ("address", "email, owner", "$1, $2"),
        ("file", "owner, file, part, data", "$1, $2, $3, $4"),
    ] {
        to.rows("DEALLOCATE ALL").unwrap();
        to.prepare("put", &format!("INSERT INTO nuthatch_{table} VALUES ({places})")).unwrap();
        for row in from.rows(&format!("SELECT {columns} FROM nuthatch_{table} {which}")).unwrap() {
            let values: Vec<[&[u8]; 1]> = row.iter().map(|v| [&v[..]]).collect();
            to.bind("put", &values.iter().map(|v| &v[..]).collect::<Vec<_>>()).unwrap();
        }
        to.sync().unwrap();
        to.finish().unwrap();
    }
}

pub struct Process {
    child: Child,
    said: BufReader<ChildStderr>,
}

impl Process {
    /// The next line it says; empty once it has ended.
    pub fn line(&mut self) -> String {
        let mut line = String::new();
        self.said.read_line(&mut line).unwrap();
        line
    }
}

/// Waits for something the server does in its own time.
#[track_caller]
pub fn eventually(mut done: impl FnMut() -> bool) {
    let late = Instant::now() + LATE;
    while !done() {
        assert!(Instant::now() < late, "not after {LATE:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What it says of a lost session, attachments and all.
pub const LOST: [&str; 3] = [
    "is lost, and requests wait for it",
    "an attachment could not be saved or read. PostgreSQL: terminating connection",
    "connected to",
];

/// Tells threads that the test is over once this is dropped: else they would keep a failed test from ending.
pub struct Ends<'a>(pub &'a AtomicBool);

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// An answer with its lists by id. The server gives them in any order.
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
    /// more variables for the process
    pub env: Vec<(&'static str, String)>,
    /// what it said before it served
    pub said: String,
    /// What it may say. Any other line, a panic too, fails the test.
    known: Vec<&'static str>,
    /// how far its clock is ahead, and file that says so
    ahead: u64,
    clock: std::path::PathBuf,
}

impl Server {
    pub fn start() -> Server {
        let mut s = Server::new();
        s.boot();
        s
    }

    /// One that drops nobody from memory by itself, for tests that change rows behind its back.
    pub fn steady() -> Server {
        let mut s = Server::new();
        s.env.push(("NUTHATCH_TEST_FORGETFUL", "0".to_owned()));
        s.boot();
        s
    }

    /// For a test that makes trouble: it may complain about that.
    pub fn may_say(mut self, what: &[&'static str]) -> Server {
        self.known.extend(what);
        self
    }

    /// How many parts of files the database holds.
    pub fn parts(&self) -> usize {
        self.sql("SELECT FROM nuthatch_file").len()
    }

    /// Not started, on a database that exists.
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

    /// Not started, on an empty database.
    pub fn new() -> Server {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let database = format!("nuthatch_test_{}_{n}", std::process::id());
        self::database("postgres").rows(&format!("CREATE DATABASE {database}")).unwrap();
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

    /// Starts a server process, which may not listen yet.
    pub fn spawn(&self) -> Process {
        let mut child = Self::command(&self.database)
            .arg("serve")
            // it takes a free port itself and says which
            .env("NUTHATCH_LISTEN", "127.0.0.1:0")
            .env("NUTHATCH_TEST_CLOCK", &self.clock)
            .envs(self.env.iter().cloned())
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let said = BufReader::new(child.stderr.take().unwrap());
        Process { child, said }
    }

    /// Makes this process the server once it says where it listens, or returns its last words.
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

    pub fn pid(&self) -> u32 {
        self.process.as_ref().unwrap().child.id()
    }

    /// The next line it says.
    pub fn line(&mut self) -> String {
        self.process.as_mut().unwrap().line()
    }

    /// Waits until it says this, and returns the line.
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

    /// Moves server's clock on, and returns once it has done all that is due by then.
    pub fn pass(&mut self, seconds: u64) {
        self.ahead += seconds;
        let next = self.clock.with_extension("next");
        std::fs::write(&next, self.ahead.to_string()).unwrap();
        std::fs::rename(&next, &self.clock).unwrap();
        // first answer may leave before end of its turn, second one shows that turn is over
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

    /// Without warning, as a power cut would.
    #[track_caller]
    pub fn kill(&mut self) {
        if let Some(Process { mut child, said }) = self.process.take() {
            child.kill().unwrap();
            child.wait().unwrap();
            said.lines().for_each(|line| self.accept(&line.unwrap()));
        }
    }

    pub fn command_line(&self, args: &[&str]) -> std::process::Output {
        Self::command(&self.database).args(args).output().unwrap()
    }

    /// What the page sends of a new link: the invitation and the address in it.
    pub fn invite(&self, email: &str) -> (String, String) {
        let out = self.command_line(&["invite", email]);
        let said = String::from_utf8(out.stdout).unwrap();
        let link = said.trim().strip_prefix(ORIGIN).and_then(|l| l.strip_prefix("/#")).unwrap();
        let mut fields = form_urlencoded::parse(link.as_bytes()).map(|(_, value)| value.into_owned());
        (fields.next().unwrap(), fields.next().unwrap())
    }

    /// Runs a statement in the server's database.
    pub fn sql(&self, sql: &str) -> Vec<Vec<bytes::Bytes>> {
        database(&self.database).rows(sql).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_file(&self.clock);
        let _ = database("postgres").rows(&format!("DROP DATABASE {} WITH (FORCE)", self.database));
    }
}

/// Stands between a server and PostgreSQL, and hangs up when told to.
pub struct Relay {
    pub url: String,
    cut: Arc<AtomicU8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// PostgreSQL never hears of the save
    Before = 1,
    /// the server never hears that it is saved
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
        let cut = Arc::new(AtomicU8::new(0));
        let shared = cut.clone();
        std::thread::spawn(move || {
            for server in listener.incoming() {
                let (server, postgres) = (server.unwrap(), TcpStream::connect(&place).unwrap());
                let ways = [(&server, &postgres), (&postgres, &server)]
                    .map(|(from, to)| (from.try_clone().unwrap(), to.try_clone().unwrap()));
                for (saves, (from, to)) in [true, false].into_iter().zip(ways) {
                    let cut = shared.clone();
                    std::thread::spawn(move || carry(saves, from, to, &cut));
                }
            }
        });
        Relay { url: format!("{user}@127.0.0.1:{port}/{database}"), cut }
    }

    /// Hangs up at the next save.
    pub fn cut(&self, when: Cut) {
        self.cut.store(when as u8, Ordering::SeqCst);
    }
}

fn carry(saves: bool, mut from: TcpStream, mut to: TcpStream, cut: &AtomicU8) {
    const SAVED: u8 = 3;
    let mut chunk = [0; 65536];
    while let Ok(n) = from.read(&mut chunk)
        && n > 0
    {
        let when = cut.load(Ordering::SeqCst);
        // the statement's name in the message that runs it
        let save = saves && chunk[..n].windows(8).any(|w| w == b"\0append\0");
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

/// One keep-alive connection.
pub struct Http {
    pub stream: TcpStream,
    buf: Vec<u8>,
}

impl Http {
    pub fn new(port: u16) -> Http {
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(LATE)).unwrap();
        Http { stream, buf: Vec::new() }
    }

    pub fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut text = format!(
            "{method} {path} HTTP/1.1\r\nhost: vault.example.org\r\ncontent-length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            text += &format!("{k}: {v}\r\n");
        }
        self.stream.write_all(&[text.as_bytes(), b"\r\n", body].concat())
    }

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
        Ok(Answer { status: text[9..12].parse().unwrap(), head: text, body })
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
                // a program that another test started has ended; with a timeout set, the system does not go on by itself
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Whether server has hung up.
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

    /// The next WebSocket frame: its kind and what it holds. `None` once the server hung up.
    pub fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            if self.buf.len() >= 2 {
                let (head, len) = match self.buf[1] {
                    126 if self.buf.len() < 4 => (4, 0),
                    126 => (4, usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]))),
                    n => (2, usize::from(n)),
                };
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

    /// The next live update, or the answer to a handshake.
    #[track_caller]
    pub fn hears(&mut self) -> Vec<u8> {
        loop {
            match self.frame() {
                // SignalR's own ping comes whenever it likes
                Some((2, body)) if body != b"\x02\x91\x06" => return body,
                Some(_) => {}
                None => panic!("the server hung up"),
            }
        }
    }

    /// All live updates until now, without a guess how long one takes: what the server had to say of an answered
    /// request comes before its answer to a ping. Two pings, so that the turn that read the first is over.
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

/// A passkey that always finds its user present and verified.
pub struct Passkey {
    key: EcdsaKeyPair,
    pub id: Vec<u8>,
    pub user: Vec<u8>,
    pub flags: u8,
    pub origin: String,
}

impl Passkey {
    pub fn new(user: Vec<u8>) -> Passkey {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let id = digest(&SHA256, key.public_key().as_ref()).as_ref()[..20].to_vec();
        Passkey { key, id, user, flags: 5, origin: ORIGIN.into() }
    }

    fn auth(&self, rp: &str, flags: u8) -> Vec<u8> {
        [digest(&SHA256, rp.as_bytes()).as_ref(), &[flags, 0, 0, 0, 0]].concat()
    }

    fn client(&self, kind: &str, challenge: &str) -> Vec<u8> {
        json!({"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": false})
            .to_string()
            .into()
    }

    pub fn register(&self, options: &Value) -> Value {
        let mut auth = self.auth(options["rp"]["id"].as_str().unwrap(), self.flags | 64);
        auth.extend([0; 16]);
        auth.extend((self.id.len() as u16).to_be_bytes());
        auth.extend(&self.id);
        let spki = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(
            self.key.public_key(),
        )
        .unwrap();
        json!({
            "authenticatorData": B64.encode(auth),
            "clientDataJSON": B64.encode(self.client("webauthn.create", options["challenge"].as_str().unwrap())),
            "publicKey": B64.encode(spki.as_ref()),
            "publicKeyAlgorithm": -7,
        })
    }

    pub fn assert(&self, options: &Value) -> Value {
        // no hand is faster, and a challenge must be newer than the last one answered
        std::thread::sleep(std::time::Duration::from_millis(2));
        let auth = self.auth(options["rpId"].as_str().unwrap(), self.flags);
        let client = self.client("webauthn.get", options["challenge"].as_str().unwrap());
        let signed = [&auth, digest(&SHA256, &client).as_ref()].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": B64.encode(auth),
                "clientDataJSON": B64.encode(client),
                "signature": B64.encode(signature.as_ref()),
                "userHandle": B64.encode(&self.user),
            },
        })
    }
}

pub fn form(fields: &[(&str, &str)]) -> Vec<u8> {
    form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish().into_bytes()
}

pub fn wrapped() -> Value {
    json!({"encryptedUserKey": "4.dXNlcg==", "encryptedPublicKey": "2.cHVi|a|b", "encryptedPrivateKey": "2.cHJp|a|b"})
}

fn merge(mut a: Value, b: Value) -> Value {
    a.as_object_mut().unwrap().extend(b.as_object().unwrap().clone());
    a
}

pub fn new_passkey(key: &Passkey, options: &Value) -> Value {
    merge(json!({"registration": key.register(options), "name": "Key"}), wrapped())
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

/// A signed-in app.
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

/// Makes an account and gives its passkey.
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
    form(&[
        ("grant_type", "webauthn"),
        ("scope", "api offline_access"),
        ("client_id", "browser"),
        ("deviceType", kind),
        ("deviceIdentifier", device),
        ("deviceName", "chrome"),
        ("token", options["token"].as_str().unwrap()),
        ("deviceResponse", &key.assert(&options["options"]).to_string()),
    ])
}

impl App {
    pub fn login(s: &Server, key: &Passkey, n: u32) -> App {
        App::login_as(s, key, n, "2")
    }

    /// kind: 0 is Android, 1 is iOS, 2 the extension for Chrome
    pub fn login_as(s: &Server, key: &Passkey, n: u32, kind: &str) -> App {
        let mut http = Http::new(s.port);
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        let body = login_body(key, &options, &device_id(n), kind);
        let login = http.call("POST", "/identity/connect/token", &[], &body).ok().json();
        App::from(http, login, n)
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

    pub fn get(&mut self, path: &str) -> Value {
        self.call("GET", path, Value::Null).ok().json()
    }

    pub fn sync(&mut self) -> Value {
        ordered(self.get("/api/sync?excludeDomains=true"))
    }

    /// The same device over another connection.
    pub fn again(&self, s: &Server) -> App {
        let (device, token, refresh) = (self.device.clone(), self.token.clone(), self.refresh.clone());
        App { http: Http::new(s.port), device, token, refresh, login: Value::Null }
    }

    pub fn reconnect(&mut self, s: &Server) {
        self.http = Http::new(s.port);
    }
}

/// As the extension sends a login.
pub fn cipher(name: &str) -> Value {
    json!({
        "type": 1, "encryptedFor": "x", "folderId": null, "organizationId": null, "name": name, "notes": null,
        "favorite": false, "reprompt": 0, "key": "2.a|b|c",
        "login": {"uris": [{"uri": "2.u|v|w", "match": null}], "username": "2.n|a|m", "password": "2.p|w|d", "totp": null},
        "fields": [], "passwordHistory": null, "lastKnownRevisionDate": null,
    })
}

/// A device's socket for live updates.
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

/// SignalR's handshake as one masked frame; the mask is zero.
pub fn greet(socket: &mut Http) {
    use std::io::Write;
    socket.stream.write_all(b"\x81\x83\0\0\0\0{}\x1e").unwrap();
}
