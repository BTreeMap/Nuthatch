//! Phones, run by their apps' own code (`phones/`). Test stands in for person, system, network and push: after every
//! request and every write of app it decides what goes on, what is lost, and when system ends app.
//!
//!     PHONE=<program> LIVES=300 cargo test --test lives -- --ignored
//!
//! They talk in lines of JSON. Test says what it does (`do`): `new` phone, `clock`, `go` for what waits (`at`) with answer or
//! without, `end` of app and new start, `state`, or a wish with number `n`. Phone says what it asks server (`ask`) or
//! has `kept`, both with `at`, which wish is `done` or `failed`, and `idle` once it can do nothing more by itself.

mod common;

use common::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const PHONE: u32 = 50;
/// Phone has a second clock that only runs forward.
const SWITCHED_ON: f64 = 1_700_000_000.0;

/// One program lives many lives.
struct Phone {
    child: Child,
    /// None: it ends
    tell: Option<ChildStdin>,
    said: BufReader<ChildStdout>,
    /// requests, with answer once there is one
    asks: Vec<(Value, Option<(u16, String)>)>,
    /// writes after which app waits
    kept: Vec<Value>,
    /// that app has not fulfilled
    wishes: usize,
    n: usize,
    diary: Vec<String>,
    /// seconds by which its clock and server's are ahead
    ahead: u64,
    /// when somebody last changed vault at server
    changed: f64,
}

impl Phone {
    fn new() -> Phone {
        let program = std::env::var("PHONE").expect("PHONE names program of a phone");
        let mut words = program.split(' ');
        let mut command = Command::new(words.next().unwrap());
        let mut child = command.args(words).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let (tell, said) = (child.stdin.take(), BufReader::new(child.stdout.take().unwrap()));
        let (asks, kept, diary) = (vec![], vec![], vec![]);
        Phone { child, tell, said, asks, kept, wishes: 0, n: 0, diary, ahead: 0, changed: 0.0 }
    }

    fn notes(&mut self, what: impl std::fmt::Display) {
        self.diary.push(what.to_string().chars().take(200).collect());
    }

    /// Until app waits again. Some: its state, if that was asked for.
    fn does(&mut self, command: Value) -> Option<Value> {
        writeln!(self.tell.as_ref().unwrap(), "{command}").unwrap();
        let mut state = None;
        loop {
            let mut line = String::new();
            self.said.read_line(&mut line).unwrap();
            let mut said: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
            if said["ask"].is_string() {
                self.asks.push((said, None));
            } else if said["kept"].is_string() {
                self.kept.push(said["at"].take());
            } else if said["state"].is_object() {
                state = Some(said["state"].take());
            } else if said["idle"] == 1 {
                return state;
            } else {
                self.wishes -= 1;
                self.notes(format_args!("  {}", line.trim_end()));
            }
        }
    }

    fn state(&mut self) -> Value {
        self.does(json!({"do": "state"})).unwrap()
    }

    fn wants(&mut self, mut wish: Value) {
        self.notes(format_args!("wish {wish}"));
        self.n += 1;
        self.wishes += 1;
        wish["n"] = json!(self.n);
        self.does(wish);
    }

    fn goes_on(&mut self, d: &mut Dice) {
        if !self.kept.is_empty() {
            let at = self.kept.swap_remove(d.roll(self.kept.len()));
            self.does(json!({"do": "go", "at": at}));
        }
    }

    /// One request gets to server, or one answer to phone.
    fn network(&mut self, s: &Server, d: &mut Dice) {
        if self.asks.is_empty() {
            return;
        }
        let which = d.roll(self.asks.len());
        let ask = &self.asks[which].0;
        let what = ask["ask"].as_str().unwrap().to_owned();
        if self.asks[which].1.is_none() {
            if ["POST /api/", "PUT /api/", "DELETE /api/"].iter().any(|it| what.starts_with(it)) {
                self.changed = now(self.ahead);
            }
            let answer = pass_on(s, ask);
            self.notes(format_args!("  {what} {}", answer.0));
            self.asks[which].1 = Some(answer);
        } else {
            let (ask, answer) = self.asks.swap_remove(which);
            let (status, body) = answer.unwrap();
            self.does(json!({"do": "go", "at": ask["at"], "status": status, "body": body}));
        }
    }

    /// Connection breaks, or proxy answers for a server that is away.
    fn trouble(&mut self, d: &mut Dice) {
        if !self.asks.is_empty() {
            let (ask, answer) = self.asks.swap_remove(d.roll(self.asks.len()));
            let away = answer.is_none() && d.roll(2) == 0;
            self.notes(format_args!("  {} {}", ask["ask"], if away { "503" } else { "is lost" }));
            let at = &ask["at"];
            self.does(if away {
                json!({"do": "go", "at": at, "status": 503, "body": "away"})
            } else {
                json!({"do": "go", "at": at})
            });
        }
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        self.tell = None;
        let _ = self.child.wait();
        if std::thread::panicking() {
            println!("{}", self.diary.join("\n"));
        }
    }
}

fn now(ahead: u64) -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64() + ahead as f64
}

fn pass_on(s: &Server, ask: &Value) -> (u16, String) {
    let (method, path) = ask["ask"].as_str().unwrap().split_once(' ').unwrap();
    let head = ask["head"].as_object().unwrap().iter().map(|(k, v)| (k.as_str(), v.as_str().unwrap()));
    // of connection between app and test
    let of_ours = ["host", "connection", "content-length", "accept-encoding"];
    let head: Vec<_> = head.filter(|(k, _)| !of_ours.contains(&&*k.to_lowercase())).collect();
    let answer = Http::new(s.port).call(method, path, &head, ask["body"].as_str().unwrap().as_bytes());
    (answer.status, String::from_utf8(answer.body).unwrap())
}

/// Each item: name, in trash, in archive. Each folder: name.
type View = BTreeMap<String, (Value, bool, bool)>;

fn view<'a>(
    items: impl Iterator<Item = (&'a str, &'a Value)>,
    folders: impl Iterator<Item = (&'a str, &'a Value)>,
) -> View {
    let set = |x: &Value| !x.is_null();
    let item = |x: &Value| (x["name"].clone(), set(&x["deletedDate"]), set(&x["archivedDate"]));
    let items = items.map(|(id, x)| (id.to_owned(), item(x)));
    items.chain(folders.map(|(id, name)| (id.to_owned(), (name.clone(), false, false)))).collect()
}

struct Life {
    s: Server,
    laptop: App,
    phone: Phone,
    user: Value,
    /// on their way
    news: Vec<Value>,
    d: Dice,
}

impl Life {
    /// Phone has just been let in, and has seen vault.
    fn begins(mut phone: Phone, seed: u64) -> Life {
        let s = Server::start();
        let key = join(&s, "a@example.org");
        let mut laptop = App::login(&s, &key, 1);
        laptop.call("POST", "/api/ciphers", cipher(&sealed())).ok();
        let user = laptop.sync()["profile"]["id"].clone();
        let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(PHONE), "publicKey": "cGhvbmU=", "accessCode": "code", "type": 0});
        let request =
            Http::new(s.port).call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok();
        let request = request.json()["id"].as_str().unwrap().to_owned();
        let yes = json!({"key": "4.c2VhbGVk", "requestApproved": true});
        laptop.call("PUT", &format!("/api/auth-requests/{request}"), yes).ok();

        (phone.asks, phone.kept, phone.diary, phone.ahead) = (vec![], vec![], vec![], 0);
        phone.does(json!({"do": "new", "device": device_id(PHONE)}));
        let d = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut life = Life { s, laptop, phone, user, news: vec![], d };
        life.time_passes(0);
        life.gets(json!({"do": "sign in", "email": "a@example.org", "code": "code", "request": request}));
        life.gets(json!({"do": "pull"}));
        life
    }

    /// A wish, and everything goes well until it is fulfilled.
    fn gets(&mut self, wish: Value) {
        self.phone.wants(wish);
        self.finishes();
    }

    fn finishes(&mut self) {
        while self.phone.wishes > 0 {
            assert!(self.phone.asks.len() + self.phone.kept.len() > 0, "app waits for nothing");
            self.phone.goes_on(&mut self.d);
            self.phone.network(&self.s, &mut self.d);
        }
    }

    fn time_passes(&mut self, seconds: u64) {
        if seconds > 0 {
            self.phone.ahead += seconds;
            self.s.jump(seconds);
        }
        let now = now(self.phone.ahead);
        self.phone.does(json!({"do": "clock", "wall": now, "forward": now - SWITCHED_ON}));
    }

    fn person(&mut self) {
        let shown = self.shown();
        let state = self.phone.state();
        // server's ids differ from run to run, names do not
        let mut one_of = |all: &str| {
            let mut all: Vec<_> = state[all].as_object().unwrap().keys().collect();
            all.sort_unstable_by_key(|id| shown[*id].0.to_string());
            self.d.one(&all).map(|id| (*id).clone())
        };
        let (id, folder) = (one_of("ciphers"), one_of("folders"));
        let wish = match (self.d.roll(14), id, folder) {
            (0, Some(id), _) => json!({"do": "add", "id": id, "name": sealed()}),
            (1 | 2, Some(id), _) => json!({"do": "edit", "id": id, "name": sealed()}),
            (3, Some(id), _) => json!({"do": "trash", "id": id}),
            (4, Some(id), _) => json!({"do": "restore", "id": id}),
            (5, Some(id), _) => json!({"do": "archive", "id": id}),
            (6, Some(id), _) => json!({"do": "unarchive", "id": id}),
            (7, Some(id), _) => json!({"do": "delete", "id": id}),
            (8, ..) => json!({"do": "add folder", "name": sealed()}),
            (9, _, Some(id)) => json!({"do": "rename folder", "id": id, "name": sealed()}),
            (10, _, Some(id)) => json!({"do": "delete folder", "id": id}),
            (11, ..) => json!({"do": "pull"}),
            _ => json!({"do": "open"}),
        };
        self.phone.wants(wish);
    }

    fn laptop(&mut self) {
        let there = self.there();
        let mut all: Vec<_> = there["ciphers"].as_array().unwrap().iter().collect();
        all.sort_unstable_by_key(|one| one["name"].to_string());
        self.phone.changed = now(self.phone.ahead);
        let (topic, made) = match self.d.one(&all) {
            Some(one) if self.d.roll(3) > 0 => {
                let mut item = (*one).clone();
                item["lastKnownRevisionDate"] = item["revisionDate"].clone();
                item["name"] = json!(sealed());
                let path = format!("/api/ciphers/{}", item["id"].as_str().unwrap());
                (0, self.laptop.call("PUT", &path, item).ok().json())
            }
            _ => (1, self.laptop.call("POST", "/api/ciphers", cipher(&sealed())).ok().json()),
        };
        self.phone.notes(format_args!("laptop {} {}", ["edits", "adds"][topic], made["id"]));
        let about = json!({"id": made["id"], "userId": self.user, "organizationId": null, "collectionIds": null, "revisionDate": made["revisionDate"]});
        self.news.push(json!({"type": topic, "payload": about.to_string()}));
    }

    fn there(&mut self) -> Value {
        self.laptop.reconnect(&self.s);
        self.laptop.renew();
        self.laptop.sync()
    }

    fn at_server(&mut self) -> View {
        let sync = self.there();
        let all = |name: &str| sync[name].as_array().unwrap().iter().map(|x| (x["id"].as_str().unwrap(), x));
        view(all("ciphers"), all("folders").map(|(id, x)| (id, &x["name"])))
    }

    fn shown(&mut self) -> View {
        let state = self.phone.state();
        assert_eq!(state["signedIn"], true, "app has signed out");
        let all = |name: &str| state[name].as_object().unwrap().iter().map(|(id, x)| (id.as_str(), x));
        view(all("ciphers"), all("folders"))
    }

    fn some_time(&mut self, rough: bool) {
        for _ in 0..60 {
            match self.d.roll(20) {
                0..8 => self.phone.goes_on(&mut self.d),
                8..13 if rough && self.d.roll(12) == 0 => self.phone.trouble(&mut self.d),
                8..13 => self.phone.network(&self.s, &mut self.d),
                13 | 14 if self.phone.wishes < 3 => self.person(),
                15 | 16 => self.laptop(),
                17 if !self.news.is_empty() => {
                    let data = self.news.remove(0);
                    self.phone.wants(json!({"do": "push", "data": data}));
                }
                18 if rough => {
                    let seconds = [1, 40, 700, 4000][self.d.roll(4)];
                    self.phone.notes(format_args!("asleep for {seconds} s"));
                    while seconds > 1 && !self.phone.asks.is_empty() {
                        self.phone.trouble(&mut self.d);
                    }
                    self.time_passes(seconds);
                }
                19 if rough && self.d.roll(10) == 0 => {
                    self.phone.notes("server starts again");
                    self.s.kill();
                    self.s.boot();
                }
                _ => {}
            }
            self.time_passes(0);
        }
    }
}

/// `rough`: connections break, phone sleeps, system ends app in midst of its work, server starts again.
/// Returns whether pulling down list was enough for phone to show what server has.
fn life(phone: Phone, seed: u64, rough: bool) -> (Phone, bool) {
    let mut l = Life::begins(phone, seed);
    for _ in 0..4 {
        l.phone.wants(json!({"do": "open"}));
        l.some_time(rough);
        if rough {
            l.phone.notes("system ends app");
            (l.phone.asks, l.phone.kept, l.phone.wishes) = (vec![], vec![], 0);
            l.phone.does(json!({"do": "end"}));
        } else {
            l.finishes();
        }
    }
    l.time_passes(1);
    let synced = l.phone.state()["synced"].as_f64();
    l.gets(json!({"do": "pull"}));
    let there = l.at_server();
    let enough = l.shown() == there;
    if !enough {
        // Both apps note when a sync ended, not when server answered. They miss a change in between until next one.
        assert!(synced >= Some(l.phone.changed), "phone shows {:#?}, server has {there:#?}", l.shown());
        l.gets(json!({"do": "sync"}));
        assert_eq!(l.shown(), there);
    }
    (l.phone, enough)
}

#[test]
#[ignore = "needs PHONE"]
fn every_wish_comes_true() {
    let mut l = Life::begins(Phone::new(), 1);
    let first = |all: View| all.into_keys().next().unwrap();
    let id = first(l.shown());
    let (old, new) = (sealed(), sealed());
    for (wish, trash, archive) in [
        (json!({"do": "edit", "id": id, "name": old}), false, false),
        (json!({"do": "trash", "id": id}), true, false),
        (json!({"do": "restore", "id": id}), false, false),
        (json!({"do": "archive", "id": id}), false, true),
        (json!({"do": "unarchive", "id": id}), false, false),
    ] {
        println!("{wish}");
        l.gets(wish);
        assert_eq!(l.at_server(), [(id.clone(), (json!(old), trash, archive))].into());
        assert_eq!(l.shown(), l.at_server());
    }
    l.gets(json!({"do": "add", "id": id, "name": new}));
    l.gets(json!({"do": "delete", "id": id}));
    let all: Vec<_> = l.at_server().into_values().collect();
    assert_eq!(all, [(json!(new), false, false)]);
    let id = first(l.shown());
    l.gets(json!({"do": "delete", "id": id}));

    l.gets(json!({"do": "add folder", "name": old}));
    let id = first(l.shown());
    l.gets(json!({"do": "rename folder", "id": id, "name": new}));
    assert_eq!(l.at_server()[&id].0, json!(new));
    assert_eq!(l.shown(), l.at_server());
    l.gets(json!({"do": "delete folder", "id": id}));
    assert_eq!((l.shown(), l.at_server()), (View::new(), View::new()));
}

#[test]
#[ignore = "needs PHONE"]
fn a_phone_shows_what_the_server_has() {
    let number = |name: &str, usual: u64| std::env::var(name).map_or(usual, |n| n.parse().unwrap());
    let (seed, lives) = (number("SEED", 1), number("LIVES", 20));
    let mut phone = Phone::new();
    for rough in [false, true] {
        let mut late = 0;
        for seed in seed..seed + lives {
            println!("SEED={seed}, rough: {rough}");
            let enough;
            (phone, enough) = life(phone, seed, rough);
            late += u64::from(!enough);
        }
        println!("{late} of {lives} needed a full sync");
    }
}

/// Signed out = vault deleted, with every change that is nowhere else.
#[test]
#[ignore = "needs PHONE"]
fn a_phone_is_signed_out_only_when_it_was_removed() {
    let removed = |l: &mut Life| {
        l.laptop.call("DELETE", &format!("/api/devices/{}", device_id(PHONE)), Value::Null).ok();
    };
    // new one, or backup from before phone signed in
    let other_database = |l: &mut Life| l.s = Server::start();
    let other_secret = |l: &mut Life| {
        l.s.kill();
        l.s.env.push(("NUTHATCH_SERVER_SECRET", SECRET.replace("tests", "other tests")));
        l.s.boot();
    };
    let mut phone = Phone::new();
    for (happens, signed_out) in
        [(&removed as &dyn Fn(&mut Life), true), (&other_database, false), (&other_secret, false)]
    {
        let mut l = Life::begins(phone, 1);
        let shown = l.shown();
        happens(&mut l);
        l.gets(json!({"do": "sync"}));
        assert_eq!(l.shown(), shown);
        // only now phone has to renew its session, and that tells server which one it is
        l.time_passes(4000);
        l.gets(json!({"do": "sync"}));
        assert_eq!(l.phone.state()["signedIn"], !signed_out);
        if !signed_out {
            assert_eq!(l.shown(), shown);
        }
        phone = l.phone;
    }
}
