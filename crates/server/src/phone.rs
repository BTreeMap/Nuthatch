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

/// Between calls about one vault. News meanwhile becomes one.
const PAUSE: Duration = Duration::from_secs(5);
/// Doubled after each failure.
const RETRY: Duration = Duration::from_secs(5);
const LONGEST: Duration = Duration::from_secs(60 * 60);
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
    /// relay is away or busy
    Later(String),
    /// relay does not want this
    Never(String),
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
    /// to register with address, or to forget
    phones: HashMap<Phone, Option<String>>,
    /// news about each vault, and when last was sent
    vaults: HashMap<u128, News>,
    sent: HashMap<u128, Instant>,
    /// cannot be merged; when it came
    alone: Vec<(Instant, News)>,
    /// after failure nothing is asked before
    rest: Instant,
    delay: Duration,
    /// None: no answer yet
    works: Option<bool>,
}

impl Relay {
    fn new(account: Account) -> Relay {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(20)))
            .user_agent(concat!("Nuthatch/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Relay {
            account,
            agent,
            token: None,
            phones: HashMap::new(),
            vaults: HashMap::new(),
            sent: HashMap::new(),
            alone: Vec::new(),
            rest: Instant::now(),
            delay: RETRY,
            works: None,
        }
    }

    fn run(mut self, jobs: &Receiver<Job>) {
        // operator sees right away whether id and key are good
        let first = self.admission(false).map(drop);
        self.judge(first);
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
            while self.due().is_some_and(|due| due <= Instant::now()) {
                self.step();
            }
        }
    }

    fn take(&mut self, job: Job) {
        match job {
            Job::Register(phone, address) => drop(self.phones.insert(phone, Some(address))),
            Job::Forget(phone) => drop(self.phones.insert(phone, None)),
            Job::Tell(news) if news.topic == Topic::Asked => {
                self.alone.push((Instant::now(), news));
            }
            Job::Tell(news) => {
                self.vaults.entry(news.uid).and_modify(|old| *old = old.and(news)).or_insert(news);
            }
        }
    }

    fn due(&self) -> Option<Instant> {
        let vault = |uid: &u128| self.sent.get(uid).map_or(self.rest, |sent| *sent + PAUSE);
        let vaults = self.vaults.keys().map(vault).min();
        let others = (!self.phones.is_empty() || !self.alone.is_empty()).then_some(self.rest);
        vaults.into_iter().chain(others).min().map(|due| due.max(self.rest))
    }

    fn step(&mut self) {
        let now = Instant::now();
        self.alone.retain(|(came, _)| now.duration_since(*came) < STALE);
        self.sent.retain(|_, sent| now.duration_since(*sent) < PAUSE);
        // phone is registered before it is told anything
        if let Some((phone, address)) = self.phones.iter().next().map(|(k, v)| (*k, v.clone())) {
            let result = match address {
                Some(address) => self.call("register", &self.registration(&phone, &address)),
                None => {
                    let mut body = Vec::new();
                    body.raw(r#"{"id":"#).text(&phone.name()).raw("}");
                    self.call("delete", &body)
                }
            };
            if self.judge(result) {
                self.phones.remove(&phone);
            }
        } else if let Some((_, news)) = self.alone.first().copied() {
            let result = self.call("send", &news.body());
            if self.judge(result) {
                self.alone.remove(0);
            }
        } else if let Some(news) = self.vaults.values().find(|n| !self.sent.contains_key(&n.uid)).copied() {
            let result = self.call("send", &news.body());
            if self.judge(result) {
                self.vaults.remove(&news.uid);
                self.sent.insert(news.uid, Instant::now());
            }
        }
    }

    fn registration(&self, phone: &Phone, address: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.raw(r#"{"deviceId":"#).text(&phone.name()).raw(r#","pushToken":"#).text(address);
        out.raw(r#","userId":"#).id(phone.uid).raw(r#","identifier":"#).id(phone.dev);
        out.raw(r#","type":"#).number(phone.kind.into()).raw(r#","organizationIds":[],"installationId":"#);
        out.text(&self.account.id).raw("}");
        out
    }

    /// Says once when relay fails, once when it works again. True: call is done with.
    fn judge(&mut self, result: Result<(), Fault>) -> bool {
        let (done, fault) = match result {
            Ok(()) => (true, None),
            Err(Fault::Never(why)) => {
                eprintln!("Bitwarden's push relay did not accept a request: {why}");
                return true;
            }
            Err(Fault::Later(why)) => (false, Some(why)),
        };
        let works = fault.is_none();
        if self.works != Some(works) {
            match fault {
                None => eprintln!("phone push works"),
                Some(why) => eprintln!("phone push does not work now, and the server will try again: {why}"),
            }
        }
        self.works = Some(works);
        if works {
            self.delay = RETRY;
        } else {
            self.rest = Instant::now() + self.delay;
            self.delay = LONGEST.min(self.delay * 2);
        }
        done
    }

    fn call(&mut self, what: &str, body: &[u8]) -> Result<(), Fault> {
        let url = format!("{}/push/{what}", self.account.relay);
        for fresh in [false, true] {
            let admission = self.admission(fresh)?;
            let answer = self
                .agent
                .post(&url)
                .header("authorization", &format!("Bearer {admission}"))
                .header("content-type", "application/json")
                .send(body)
                .map_err(|e| Fault::Later(format!("{url}: {e}")))?;
            match answer.status().as_u16() {
                200..300 => return Ok(()),
                401 if !fresh => {}
                status @ (401 | 403 | 408 | 429 | 500..) => {
                    return Err(Fault::Later(format!("{url} answered {status}")));
                }
                status => return Err(Fault::Never(format!("{url} answered {status}"))),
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
        let fault = |why: String| Fault::Later(format!("{url}: {why}"));
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "api.push"),
            ("client_id", &format!("installation.{}", self.account.id)),
            ("client_secret", &self.account.key),
        ];
        let mut answer = self.agent.post(&url).send_form(form).map_err(|e| fault(e.to_string()))?;
        if answer.status() == 400 {
            return Err(Fault::Later(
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
