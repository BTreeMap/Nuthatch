//! Apple and Google deliver to Bitwarden's apps only what Bitwarden sends: goes through its relay.
//! Relay gets ids, times, kind of change, and phones' addresses, which it keeps and this server does not.
//! Loop never waits for it: thread of its own, work it cannot take is dropped.

use crate::hub::{Push, Topic};
use crate::json::Put;
use crate::text::uuid_text;
use nuthatch_core::crypto::hash;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

/// Between calls about one thing: news meanwhile becomes one. Doubled after each failure.
const PAUSE: Duration = Duration::from_secs(5);
const LONGEST: Duration = Duration::from_secs(60 * 60);
/// For an answer. Relay needs a fifth of a second, and everything else waits meanwhile.
const PATIENCE: Duration = Duration::from_secs(10);
/// Sign-in request older than this is not worth telling.
const STALE: Duration = Duration::from_secs(5 * 60);
/// Full: dropped.
const QUEUE: usize = 1024;

/// From bitwarden.com/host.
pub struct Account {
    pub id: String,
    pub key: String,
    pub relay: String,
    pub identity: String,
}

/// One app can hold several accounts of one server.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Phone {
    pub uid: u128,
    pub dev: u128,
    /// `Device::type`
    pub kind: u8,
    /// signed in, ms
    pub since: u64,
}

enum Job {
    /// with its address
    Register(Phone, String),
    Forget(Phone),
    Tell(News),
}

/// Later job about same thing replaces earlier one, or is merged with it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum About {
    Phone(Phone),
    Vault(u128),
    SignIn(u128),
}

#[derive(Clone, Copy)]
struct News {
    uid: u128,
    topic: Topic,
    id: u128,
    by: Option<u128>,
    at: u64,
}

pub struct Phones(SyncSender<Job>);

impl Phones {
    pub fn start(account: Account) -> std::io::Result<Phones> {
        let (jobs, incoming) = sync_channel(QUEUE);
        std::thread::Builder::new()
            .name("phones".into())
            .spawn(move || Relay::new(account).run(&incoming))?;
        Ok(Phones(jobs))
    }

    pub fn register(&self, phone: Phone, address: String) {
        let _ = self.0.try_send(Job::Register(phone, address));
    }

    pub fn forget(&self, phone: Phone) {
        let _ = self.0.try_send(Job::Forget(phone));
    }

    pub fn tell(&self, push: &Push) {
        let Push { uid, topic, id, by, at, .. } = *push;
        let _ = self.0.try_send(Job::Tell(News { uid, topic, id, by, at }));
    }
}

impl Job {
    fn about(&self) -> About {
        match self {
            Job::Register(phone, _) | Job::Forget(phone) => About::Phone(*phone),
            Job::Tell(news) if news.topic == Topic::Asked => About::SignIn(news.id),
            Job::Tell(news) => About::Vault(news.uid),
        }
    }
}

impl News {
    /// One piece of news for two.
    fn and(self, later: News) -> News {
        let same = self.topic == later.topic && self.id == later.id;
        let (topic, id) = if same { (later.topic, later.id) } else { (Topic::Vault, 0) };
        News { topic, id, by: later.by.filter(|_| self.by == later.by), ..later }
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.raw(r#"{"userId":"#).id(self.uid).raw(r#","organizationId":null,"deviceId":"#);
        match self.by {
            Some(dev) => out.id(dev).raw(r#","identifier":"#).id(dev),
            None => out.raw(r#"null,"identifier":null"#),
        };
        out.raw(r#","type":"#).number(self.topic as u64).raw(r#","clientType":null,"installationId":null"#);
        out.raw(r#","payload":{"userId":"#).id(self.uid);
        match self.topic {
            Topic::Vault => out.raw(r#","date":"#).date(self.at),
            Topic::Asked | Topic::Answered => out.raw(r#","id":"#).id(self.id),
            _ => {
                out.raw(r#","organizationId":null,"collectionIds":null,"id":"#).id(self.id);
                out.raw(r#","revisionDate":"#).date(self.at)
            }
        };
        out.raw("}}");
        out
    }
}

impl Phone {
    /// Relay's name for it, same as long as it is signed in: nothing to keep.
    /// Relay has several hubs, each for phones that were new in certain years. It reads that time from last six bytes,
    /// as SQL Server writes it: days since 1900, then 1/300 s. Hub for 2025 never answered (2026-12-27).
    fn name(&self) -> String {
        const DAY: u64 = 24 * 60 * 60 * 1000;
        let h = hash(&[&b"phone"[..], &self.uid.to_be_bytes(), &self.dev.to_be_bytes()].concat());
        let h = u128::from_be_bytes(*h.first_chunk().expect("a hash is longer"));
        let new = ((25_567 + self.since / DAY) << 32) | (self.since % DAY * 3 / 10);
        uuid_text((h >> 48 << 48) | u128::from(new))
    }
}

enum Fault {
    /// relay lets nothing in from this server
    Closed(String),
    /// relay is away or busy, or cannot do this for this phone: looks the same
    Failed(String),
    /// relay does not want this
    Refused(String),
}

/// When to call.
struct Turn {
    due: Instant,
    /// after next failure
    wait: Duration,
}

impl Turn {
    fn now() -> Turn {
        Turn { due: Instant::now(), wait: PAUSE }
    }

    fn done(&mut self) {
        *self = Turn { due: Instant::now() + PAUSE, wait: PAUSE };
    }

    fn failed(&mut self) {
        self.due = Instant::now() + self.wait;
        self.wait = LONGEST.min(self.wait * 2);
    }
}

struct Task {
    came: Instant,
    /// None: done, and pausing
    job: Option<Job>,
    turn: Turn,
}

#[derive(Deserialize)]
struct Granted {
    access_token: String,
    expires_in: u64,
}

struct Relay {
    account: Account,
    agent: ureq::Agent,
    /// until when
    token: Option<(String, Instant)>,
    /// Each has its own turn: one that fails holds up no other.
    tasks: HashMap<About, Task>,
    /// all wait for this one
    door: Turn,
    /// None: no answer yet
    works: Option<bool>,
}

impl Relay {
    fn new(account: Account) -> Relay {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(PATIENCE))
            .user_agent(concat!("Nuthatch/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Relay { account, agent, token: None, tasks: HashMap::new(), door: Turn::now(), works: None }
    }

    fn run(mut self, jobs: &Receiver<Job>) {
        // operator sees right away whether id and key are good
        let first = self.admission(false).map(drop);
        self.judge(first, &mut Turn::now());
        loop {
            let job = match self.due() {
                None => jobs.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(due) => jobs.recv_timeout(due.saturating_duration_since(Instant::now())),
            };
            match job {
                Ok(job) => std::iter::once(job).chain(jobs.try_iter()).for_each(|job| self.take(job)),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if self.due().is_some_and(|due| due <= Instant::now()) {
                self.step();
            }
        }
    }

    fn take(&mut self, job: Job) {
        let now = Instant::now();
        let new = || Task { came: now, job: None, turn: Turn::now() };
        let task = self.tasks.entry(job.about()).or_insert_with(new);
        task.job = Some(match (task.job.take(), job) {
            (Some(Job::Tell(old)), Job::Tell(news)) => Job::Tell(old.and(news)),
            (_, job) => job,
        });
        // changed: worth a try, however often it failed
        task.turn.due = task.turn.due.min(now + PAUSE);
    }

    fn due(&self) -> Option<Instant> {
        self.tasks.values().map(|task| task.turn.due).min().map(|due| due.max(self.door.due))
    }

    fn step(&mut self) {
        self.tasks.retain(|about, task| !matches!(about, About::SignIn(_)) || task.came.elapsed() < STALE);
        let first = self.tasks.iter().min_by_key(|(_, task)| task.turn.due).map(|(about, _)| *about);
        let Some((about, mut task)) = first.and_then(|about| self.tasks.remove_entry(&about)) else { return };
        // pause is over
        let Some(job) = &task.job else { return };
        let result = self.call(job);
        if self.judge(result, &mut task.turn) {
            task.job = None;
        }
        self.tasks.insert(about, task);
    }

    fn registration(&self, phone: &Phone, address: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.raw(r#"{"deviceId":"#).text(&phone.name()).raw(r#","pushToken":"#).text(address);
        out.raw(r#","userId":"#).id(phone.uid).raw(r#","identifier":"#).id(phone.dev);
        out.raw(r#","type":"#).number(phone.kind.into()).raw(r#","organizationIds":[],"installationId":"#);
        out.text(&self.account.id).raw("}");
        out
    }

    /// Says once when relay fails, once when it works again. True: job is done with.
    fn judge(&mut self, result: Result<(), Fault>, turn: &mut Turn) -> bool {
        let fault = match result {
            Ok(()) => {
                turn.done();
                self.door = Turn::now();
                None
            }
            Err(Fault::Refused(why)) => {
                turn.done();
                eprintln!("Bitwarden's push relay did not accept a request: {why}");
                return true;
            }
            Err(Fault::Closed(why)) => {
                self.door.failed();
                Some(why)
            }
            Err(Fault::Failed(why)) => {
                let again = turn.wait > PAUSE;
                turn.failed();
                // said before: others may work all along
                if again {
                    return false;
                }
                Some(why)
            }
        };
        let works = fault.is_none();
        if self.works.replace(works) != Some(works) {
            match fault {
                None => eprintln!("phone push works"),
                Some(why) => eprintln!("phone push does not work now, and the server will try again: {why}"),
            }
        }
        works
    }

    fn call(&mut self, job: &Job) -> Result<(), Fault> {
        let (what, body) = match job {
            Job::Register(phone, address) => ("register", self.registration(phone, address)),
            Job::Forget(phone) => {
                let mut body = Vec::new();
                body.raw(r#"{"id":"#).text(&phone.name()).raw("}");
                ("delete", body)
            }
            Job::Tell(news) => ("send", news.body()),
        };
        let url = format!("{}/push/{what}", self.account.relay);
        for fresh in [false, true] {
            let admission = self.admission(fresh)?;
            let answer = self
                .agent
                .post(&url)
                .header("authorization", &format!("Bearer {admission}"))
                .header("content-type", "application/json")
                .send(&body)
                .map_err(|e| Fault::Failed(format!("{url}: {e}")))?;
            match answer.status().as_u16() {
                200..300 => return Ok(()),
                401 if !fresh => {}
                status => {
                    let kind = match status {
                        401 | 403 | 429 => Fault::Closed,
                        408 | 500.. => Fault::Failed,
                        _ => Fault::Refused,
                    };
                    return Err(kind(format!("{url} answered {status}")));
                }
            }
        }
        unreachable!("the second answer is returned")
    }

    fn admission(&mut self, fresh: bool) -> Result<String, Fault> {
        if let Some((token, until)) = &self.token
            && !fresh
            && Instant::now() < *until
        {
            return Ok(token.clone());
        }
        self.token = None;
        let url = format!("{}/connect/token", self.account.identity);
        let fault = |why: String| Fault::Closed(format!("{url}: {why}"));
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "api.push"),
            ("client_id", &format!("installation.{}", self.account.id)),
            ("client_secret", &self.account.key),
        ];
        let mut answer = self.agent.post(&url).send_form(form).map_err(|e| fault(e.to_string()))?;
        if answer.status() == 400 {
            return Err(Fault::Closed(
                "Bitwarden does not accept NUTHATCH_PUSH_ID and NUTHATCH_PUSH_KEY".into(),
            ));
        }
        let body = answer
            .body_mut()
            .with_config()
            .limit(64 << 10)
            .read_to_vec()
            .map_err(|e| fault(e.to_string()))?;
        let granted: Granted =
            serde_json::from_slice(&body).map_err(|_| fault(format!("answered {}", answer.status())))?;
        // well before end: clocks differ
        let until = Instant::now() + Duration::from_secs(granted.expires_in.min(86_400) / 2);
        self.token = Some((granted.access_token.clone(), until));
        Ok(granted.access_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_request_to_sign_in_gets_too_old() {
        let account = [(); 4].map(|()| String::new());
        let [id, key, relay, identity] = account;
        let mut relay = Relay::new(Account { id, key, relay, identity });
        for (topic, id) in [(Topic::Vault, 0), (Topic::Asked, 1), (Topic::Asked, 2)] {
            relay.take(Job::Tell(News { uid: 1, topic, id, by: None, at: 0 }));
        }
        for (about, task) in &mut relay.tasks {
            task.turn.due += PAUSE;
            if *about != About::SignIn(2) {
                task.came -= STALE;
            }
        }
        // has its turn, and nothing to do
        relay.tasks.insert(About::Vault(2), Task { came: Instant::now(), job: None, turn: Turn::now() });
        relay.step();
        assert!(relay.tasks.contains_key(&About::Vault(1)) && relay.tasks.contains_key(&About::SignIn(2)));
        assert_eq!(relay.tasks.len(), 2);
    }
}
