//! Every route once, its whole answer, and what each other device hears of it, as written in `answers/session.txt`.
//!
//! After `>`: request. Below it: status, unusual headers, body, then what sockets hear. Drawn values have names. What was
//! shown before (same `object`, same `id`) shows only fields that changed.
//!
//! Answer changed on purpose: `ANSWERS=write cargo test --test answers`, then read diff as app would.

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::*;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/answers/session.txt");

struct Actor {
    app: App,
    socket: Option<Http>,
}

struct Session {
    s: Server,
    actors: BTreeMap<String, Actor>,
    keys: Vec<Passkey>,
    invite: (String, String),
    /// options of the passkey prompt that waits
    options: Value,
    /// ids in the order they came up: the first is `id-1`
    ids: Vec<String>,
    /// links and codes by their names
    names: Vec<(String, String)>,
    /// last form of each object, by kind and id
    shown: BTreeMap<(String, String), Map<String, Value>>,
}

fn is_id(text: &str) -> bool {
    text.len() == 36
        && !text.starts_with("00000000-")
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn is_date(text: &str) -> bool {
    text.len() == 24 && text.ends_with('Z') && text.as_bytes()[10] == b'T' && !text.starts_with("2000-")
}

/// Known by field, never by look: some drawn texts look like words.
fn is_drawn(key: &str, text: &str) -> bool {
    match key {
        "challenge" | "token" | "refresh_token" | "CredentialId" | "credentialId" => true,
        // user handle, credential
        "id" => text.len() >= 22 && text.len() != 36,
        _ => false,
    }
}

impl Session {
    fn id(&mut self, id: &str) -> String {
        let n = self.ids.iter().position(|known| known == id).unwrap_or_else(|| {
            self.ids.push(id.to_owned());
            self.ids.len() - 1
        });
        format!("id-{}", n + 1)
    }

    /// Names in place of what is another one in every run.
    fn plain(&mut self, key: &str, value: Value) -> Value {
        match value {
            Value::Object(all) => Value::Object(
                all.into_iter().map(|(k, v)| (k.clone(), self.plain(&k, v))).collect::<Map<_, _>>(),
            ),
            Value::Array(mut all) => {
                // lists have no order
                all.sort_by_key(|one| {
                    let id = one["id"].as_str().unwrap_or_default();
                    let known = self.ids.iter().position(|known| known == id).unwrap_or(usize::MAX);
                    let fixed = if is_id(id) { "" } else { id };
                    (known, fixed.to_owned(), one["name"].to_string())
                });
                all.into_iter().map(|one| self.plain(key, one)).collect()
            }
            Value::String(text) => {
                let parts: Vec<_> = text.split('.').collect();
                if let [head, said, _] = parts[..]
                    && let (Ok(head), Ok(said)) = (B64.decode(head), B64.decode(said))
                    && let (Ok(head), Ok(mut said)) =
                        (serde_json::from_slice::<Value>(&head), serde_json::from_slice::<Value>(&said))
                {
                    let lasts = said["exp"].as_u64().unwrap() - said["nbf"].as_u64().unwrap();
                    for time in ["exp", "nbf", "iat"] {
                        said.as_object_mut().unwrap().remove(time);
                    }
                    return json!({"head": head, "says": self.plain("", said), "lasts": lasts});
                }
                if let Some(link) = text.strip_prefix(ORIGIN).filter(|link| link.starts_with("/files/")) {
                    let name = format!("link-{}", self.names.len() + 1);
                    self.names.push((name.clone(), link.to_owned()));
                    return Value::String(name);
                }
                Value::String(match &*text {
                    id if is_id(id) => self.id(id),
                    date if is_date(date) => "a date".into(),
                    drawn if is_drawn(key, drawn) => "random".into(),
                    code if key == "code" && code.len() == 6 => {
                        self.names.push(("the-code".into(), text.clone()));
                        "the-code".into()
                    }
                    _ => {
                        // an id inside a longer text
                        let mut text = text.clone();
                        for at in (0..text.len()).rev() {
                            if text.get(at..at + 36).is_some_and(is_id) {
                                let name = self.id(&text[at..at + 36]);
                                text.replace_range(at..at + 36, &name);
                            }
                        }
                        text
                    }
                })
            }
            Value::Number(n) if n.as_u64().is_some_and(|n| n > 1_600_000_000_000) => json!("milliseconds"),
            other => other,
        }
    }

    /// Leaves out what stands in the file already.
    fn news(&mut self, value: Value) -> Value {
        let mut all = match value {
            Value::Object(all) => all,
            Value::Array(all) => return all.into_iter().map(|one| self.news(one)).collect(),
            other => return other,
        };
        let known = match (all.get("object"), all.get("id")) {
            (Some(Value::String(object)), Some(Value::String(id))) => {
                self.shown.insert((object.clone(), id.clone()), all.clone()).unwrap_or_default()
            }
            _ => Map::new(),
        };
        let gone: Vec<_> = known.keys().filter(|k| !all.contains_key(*k)).cloned().collect();
        all.retain(|k, v| k == "object" || k == "id" || known.get(k) != Some(v));
        all.extend(gone.into_iter().map(|k| (k, json!("gone"))));
        all.into_iter().map(|(k, v)| (k, self.news(v))).collect::<Map<_, _>>().into()
    }

    /// What was named, for a request.
    fn real(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for (n, id) in self.ids.iter().enumerate().rev() {
            text = text.replace(&format!("id-{}", n + 1), id);
        }
        self.names.iter().rev().fold(text, |text, (name, real)| text.replace(name, real))
    }

    fn write(&mut self, out: &mut String, answer: &Answer) {
        writeln!(out, "{}", answer.status).unwrap();
        let usual = ["content-length:", "content-type: application/json", "cache-control: no-store"];
        for line in answer.head.lines().skip(1).filter(|l| !l.is_empty()) {
            if line.starts_with("etag:") {
                writeln!(out, "etag: of these contents").unwrap();
            } else if !usual.iter().any(|usual| line.starts_with(usual)) {
                writeln!(out, "{line}").unwrap();
            }
        }
        if answer.head.contains("content-type: application/json") {
            let said = self.plain("", answer.json());
            match said["message"].as_str() {
                Some(why) if said == refusal(why) => writeln!(out, "refused: {why}").unwrap(),
                _ => {
                    short(out, &self.news(said), 0);
                    out.push('\n');
                }
            }
        } else if !answer.head.contains("etag:") && !answer.body.is_empty() {
            writeln!(out, "{}", String::from_utf8_lossy(&answer.body)).unwrap();
        }
    }

    /// What the server had to say to every device meanwhile.
    fn listen(&mut self, out: &mut String) {
        let mut actors = std::mem::take(&mut self.actors);
        let mut heard: Vec<(String, Vec<&str>)> = vec![];
        for (name, actor) in &mut actors {
            let Some(socket) = &mut actor.socket else { continue };
            let mut all: Vec<_> =
                socket.heard().iter().map(|f| self.plain("", update(f)).to_string()).collect();
            if socket.is_over() {
                all.push("the end".to_owned());
                actor.socket = None;
            }
            for one in all {
                match heard.iter_mut().find(|(known, _)| *known == one) {
                    Some((_, names)) => names.push(name),
                    None => heard.push((one, vec![name])),
                }
            }
        }
        for (what, names) in heard {
            writeln!(out, "heard by {}: {what}", names.join(", ")).unwrap();
        }
        self.actors = actors;
    }

    fn sign_in(&mut self, name: &str, key: usize) -> Answer {
        let (n, kind) = match name {
            "browser" => (1, "2"),
            "phone" => (2, "0"),
            _ => (3, "8"),
        };
        let mut http = Http::new(self.s.port);
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        if name == "page" {
            let key = self.keys[key].assert_at(&options["options"], ORIGIN).to_string();
            let body = form(&[("grant_type", "webauthn"), ("client_id", "web"), ("deviceResponse", &key)]);
            let answer = http.call("POST", "/identity/connect/token", &[], &body);
            let login = answer.json();
            let token = login["access_token"].as_str().unwrap().to_owned();
            let app = App { http, device: String::new(), token, refresh: String::new(), login };
            self.actors.insert(name.to_owned(), Actor { app, socket: None });
            return answer;
        }
        let body = login_body(&self.keys[key], &options, &device_id(n), kind);
        let answer = http.call("POST", "/identity/connect/token", &[], &body);
        let app = App::from(http, answer.json(), n);
        let mut socket = listen(&self.s, &app);
        // its handshake is answered once it had time to open its vault
        self.s.pass(4);
        assert_eq!(socket.hears(), b"{}\x1e");
        self.actors.insert(name.to_owned(), Actor { app, socket: Some(socket) });
        answer
    }

    /// Runs what a line after `>` says.
    fn run(&mut self, line: &str) -> Answer {
        let (name, what) = line.split_once(' ').unwrap();
        let mut http = Http::new(self.s.port);
        if let Some(email) = what.strip_prefix("asks to join as ") {
            self.invite = self.s.invite(email);
            let body = json!({"invite": self.invite.0, "email": self.invite.1}).to_string();
            let answer = http.call("POST", "/api/join/options", &[], body.as_bytes());
            self.options = answer.json();
            return answer;
        }
        if what == "joins" {
            let user = self.options["options"]["user"]["id"].as_str().unwrap();
            let key = Passkey::new(B64.decode(user).unwrap());
            let body = json!({
                "invite": self.invite.0, "email": self.invite.1, "keys": keys(),
                "passkey": new_passkey(&key, &self.options["options"]),
            });
            self.keys.push(key);
            return http.call("POST", "/api/join", &[], body.to_string().as_bytes());
        }
        if what == "signs in" {
            return self.sign_in(name, 0);
        }
        if what == "signs in with the second passkey" {
            return self.sign_in(name, 1);
        }
        let actor = self.actors.get(name);
        let bearer = actor.map(|actor| format!("Bearer {}", actor.app.token)).unwrap_or_default();
        let mut headers = vec![];
        if actor.is_some() {
            headers.push(("authorization", &*bearer));
        }
        if name == "desktop" {
            headers.push(("origin", "bw-desktop-file://bundle"));
        }
        if what == "makes a second passkey" {
            let key = Passkey::new(self.keys[0].user.clone());
            let body = new_passkey(&key, &self.options["options"]).to_string();
            self.keys.push(key);
            return http.call("POST", "/api/webauthn", &headers, body.as_bytes());
        }
        let mut words = what.splitn(3, ' ');
        let (method, path) = (words.next().unwrap(), self.real(words.next().unwrap()));
        let refresh = actor.map(|actor| actor.app.refresh.clone()).unwrap_or_default();
        let body = self.real(words.next().unwrap_or_default()).replace("my-refresh-token", &refresh);
        let body = body.replace("\\r\\n", "\r\n");
        if body.starts_with("--") {
            headers.push(("content-type", "multipart/form-data; boundary=x"));
        }
        let answer = http.call(method, &path, &headers, body.as_bytes());
        if path.ends_with("/webauthn/options") {
            self.options = answer.json();
        }
        answer
    }
}

/// Each app looks for the reason in another place.
fn refusal(why: &str) -> Value {
    json!({
        "object": "error", "message": why, "error": "invalid_grant", "error_description": why,
        "errorModel": {"object": "error", "message": why}, "validationErrors": {"": [why]},
    })
}

/// A line for what fits in one.
fn short(out: &mut String, value: &Value, indent: usize) {
    let line = value.to_string();
    let (open, close, all): (_, _, Vec<_>) = match value {
        Value::Object(all) if line.len() > 100 => {
            ('{', '}', all.iter().map(|(k, v)| (format!("{}: ", json!(k)), v)).collect())
        }
        Value::Array(all) if line.len() > 100 => ('[', ']', all.iter().map(|v| (String::new(), v)).collect()),
        _ => return out.push_str(&line),
    };
    out.push(open);
    for (name, one) in all {
        write!(out, "\n{:indent$}  {name}", "").unwrap();
        short(out, one, indent + 2);
    }
    write!(out, "\n{:indent$}{close}", "").unwrap();
}

/// SignalR's length, then MessagePack.
fn update(frame: &[u8]) -> Value {
    let from = frame.iter().position(|b| b & 0x80 == 0).unwrap() + 1;
    let mut rest = &frame[from..];
    let length = frame[..from].iter().rev().fold(0, |all, b| all << 7 | usize::from(b & 0x7f));
    assert_eq!(length, rest.len());
    let value = unpack(&mut rest);
    assert!(rest.is_empty());
    value
}

fn unpack(b: &mut &[u8]) -> Value {
    let kind = take(b, 1)[0];
    let mut number = |n: usize| take(b, n).iter().fold(0_u64, |all, b| all << 8 | u64::from(*b));
    let (items, text) = match kind {
        0..0x80 => return json!(kind),
        0xc0 => return Value::Null,
        0xc2 | 0xc3 => return json!(kind == 0xc3),
        0xcc..=0xcf => return json!(number(1 << (kind - 0xcc))),
        0xd7 => {
            assert_eq!(number(1), 0xff);
            number(8);
            return json!("a date");
        }
        0x80..0x90 => {
            let pairs = (0..kind & 15).map(|_| (unpack(b).as_str().unwrap().to_owned(), unpack(b)));
            return Value::Object(pairs.collect());
        }
        0x90..0xa0 => (kind & 15, 0),
        0xa0..0xc0 => (0, usize::from(kind & 31)),
        0xd9 => (0, number(1) as usize),
        _ => panic!("{kind:x} is new here"),
    };
    if kind & 0xf0 == 0x90 {
        return (0..items).map(|_| unpack(b)).collect();
    }
    Value::String(String::from_utf8(take(b, text).to_vec()).unwrap())
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (front, rest) = b.split_at(n);
    *b = rest;
    front
}

#[test]
fn every_answer_is_as_written() {
    let before = std::fs::read_to_string(FILE).unwrap();
    let mut session = Session {
        s: Server::start(),
        actors: BTreeMap::new(),
        keys: vec![],
        invite: Default::default(),
        options: Value::Null,
        ids: vec![],
        names: vec![],
        shown: BTreeMap::new(),
    };
    let mut now = String::new();
    for line in before.lines() {
        if let Some(request) = line.strip_prefix("> ") {
            writeln!(now, "\n{line}").unwrap();
            let answer = session.run(request);
            session.write(&mut now, &answer);
            session.listen(&mut now);
        } else if line.starts_with("# ") {
            writeln!(now, "{}{line}", if now.is_empty() { "" } else { "\n" }).unwrap();
        }
    }
    if std::env::var("ANSWERS").is_ok_and(|v| v == "write") {
        return std::fs::write(FILE, now).unwrap();
    }
    let mut request = "";
    for (n, (was, is)) in before.lines().zip(now.lines()).enumerate() {
        if was.starts_with("> ") {
            request = was;
        }
        assert_eq!(was, is, "line {} of answers/session.txt, {request}", n + 1);
    }
    assert_eq!(before.lines().count(), now.lines().count());
}
