//! Which path does what.

use crate::account;
use crate::app::{Answer, App, NOT_FOUND, Refusal, UNREADABLE};
use crate::file;
use crate::http::{Method, Reply, Request};
use crate::hub::Seat;
use crate::icon;
use crate::json::Put;
use crate::memory::BODY;
use crate::parts::Name;
use crate::text::parse_uuid;
use crate::transfer::ROOM;
use crate::vault::{self, Mark};
use nuthatch_core::state::Claims;
use serde::Deserialize;

/// Apps that run outside a browser extension and need CORS headers: desktop, Safari.
const APP_ORIGINS: [&str; 2] = ["bw-desktop-file://bundle", "file://"];

pub fn cors(origin: &[u8]) -> Option<&'static str> {
    APP_ORIGINS.into_iter().find(|o| o.as_bytes() == origin)
}

/// Outcome a plain reply cannot express.
pub enum Next {
    Done,
    /// the connection becomes a WebSocket
    Socket(Seat),
    /// a file of this size
    File(Name, u64),
}

/// A form with a file, before its body: whose, on which item, and which.
pub fn upload(app: &mut App, r: &Request) -> Answer<(Claims, u128, u128)> {
    let c = app.claims(r.headers.token)?;
    app.user(&c)?;
    let ids = r.path.strip_prefix("/api/ciphers/").and_then(|path| path.split_once("/attachment/"));
    match ids.map(|(cipher, file)| (parse_uuid(cipher), parse_uuid(file))) {
        Some((Some(cipher), Some(file))) if r.method == Method::Post => {
            file::awaited(app, &c, cipher, file)?;
            app.allow(ROOM)?;
            Ok((c, cipher, file))
        }
        _ => Err(NOT_FOUND),
    }
}

pub fn route(app: &mut App, r: &Request, re: &mut Reply) -> Next {
    let mut parts = [""; 6];
    let mut n = 0;
    for part in r.path.split('/').filter(|p| !p.is_empty()) {
        if n == parts.len() {
            re.error(404, NOT_FOUND.1);
            return Next::Done;
        }
        parts[n] = part;
        n += 1;
    }
    let result = match &parts[..n] {
        ["api", rest @ ..] => api(app, r, rest, re),
        ["identity", rest @ ..] => identity(app, r, rest, re),
        ["notifications", rest @ ..] if r.method == Method::Get => match socket(app, r, rest) {
            Ok(seat) => return Next::Socket(seat),
            Err(refusal) => Err(refusal),
        },
        ["files", link] if r.method == Method::Get => match file::follow(app, link) {
            Ok((name, size)) => return Next::File(name, size),
            Err(refusal) => Err(refusal),
        },
        ["icons", host, "icon.png"] => {
            icon::show(app, host, re);
            Ok(())
        }
        ["alive"] => {
            re.empty();
            Ok(())
        }
        _ => Err(NOT_FOUND),
    };
    if let Err(Refusal(status, message)) = result {
        re.error(status, message);
    }
    Next::Done
}

fn query<'a>(r: &Request<'a>, name: &str) -> Option<std::borrow::Cow<'a, str>> {
    form_urlencoded::parse(r.query.as_bytes()).find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)
}

fn socket(app: &mut App, r: &Request, rest: &[&str]) -> Answer<Seat> {
    if r.headers.socket_key.is_empty() {
        return Err(UNREADABLE);
    }
    match rest {
        ["hub"] => {
            let given = query(r, "access_token");
            let c = app.claims(given.as_deref().map_or(r.headers.token, str::as_bytes))?;
            app.user(&c)?;
            Ok(Seat::User(c))
        }
        ["anonymous-hub"] => {
            let rq = query(r, "token").and_then(|t| parse_uuid(&t)).ok_or(UNREADABLE)?;
            let uid = app.asked(rq)?.ok_or(NOT_FOUND)?;
            let ask = app.here(uid)?.user(uid).and_then(|u| u.asks.get(rq)).ok_or(NOT_FOUND)?;
            Ok(Seat::Guest { uid, rq, until: ask.until })
        }
        _ => Err(NOT_FOUND),
    }
}

/// Writes into a fresh JSON reply, or refuses with nothing written.
fn json(re: &mut Reply, f: impl FnOnce(&mut Vec<u8>) -> Answer) -> Answer {
    let start = re.out.len();
    let mut result = Ok(());
    re.json(|out| result = f(out));
    if result.is_err() {
        re.out.truncate(start);
    }
    result
}

fn identity(app: &mut App, r: &Request, rest: &[&str], re: &mut Reply) -> Answer {
    match (r.method, rest) {
        (Method::Post, ["connect", "token"]) => json(re, |out| account::token(app, r.body, out)),
        (Method::Get, ["accounts", "webauthn", "assertion-options"]) => {
            re.json(|out| account::assertion_options(app, out));
            Ok(())
        }
        // apps ask before showing any way to sign in
        (Method::Post, ["accounts", "prelogin"] | ["accounts", "prelogin", "password"]) => {
            re.json(|out| {
                out.raw(r#"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null,"kdfSettings":{"kdfType":0,"iterations":600000,"memory":null,"parallelism":null},"salt":null}"#);
            });
            Ok(())
        }
        _ => Err(NOT_FOUND),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ids {
    ids: Vec<String>,
    folder_id: Option<String>,
}

fn ids(body: &[u8]) -> Answer<(Vec<u128>, u128)> {
    let sent: Ids = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let ids = sent.ids.iter().map(|id| parse_uuid(id)).collect::<Option<_>>().ok_or(UNREADABLE)?;
    Ok((ids, folder(sent.folder_id)?))
}

fn folder(id: Option<String>) -> Answer<u128> {
    id.map_or(Ok(0), |id| parse_uuid(&id).ok_or(UNREADABLE))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Partial {
    folder_id: Option<String>,
    favorite: bool,
}

#[derive(Deserialize)]
struct Created<'a> {
    /// Android's name for it is the second
    #[serde(borrow, alias = "Cipher")]
    cipher: &'a serde_json::value::RawValue,
}

const EMPTY_LIST: &str = r#"{"object":"list","data":[],"continuationToken":null}"#;

fn api(app: &mut App, r: &Request, rest: &[&str], re: &mut Reply) -> Answer {
    use Method::{Delete, Get, Post, Put};

    // before sign-in
    match (r.method, rest) {
        (Get, ["config"]) => {
            re.json(|out| config(app, out));
            return Ok(());
        }
        (Get, ["alive"]) => {
            re.json(|out| {
                out.date(app.now);
            });
            return Ok(());
        }
        // apps offer "Log in with device" only to a known device; here it is the way in
        (Get, ["devices", "knowndevice"]) => {
            re.json(|out| {
                out.raw("true");
            });
            return Ok(());
        }
        (Post, ["auth-requests"]) => {
            let device =
                std::str::from_utf8(r.headers.device_type).ok().and_then(|t| t.parse().ok()).unwrap_or(14);
            return json(re, |out| account::knock(app, device, r.body, out));
        }
        (Get, ["auth-requests", id, "response"]) => {
            let rq = parse_uuid(id).ok_or(NOT_FOUND)?;
            let code = query(r, "code").unwrap_or_default();
            return json(re, |out| account::waiting(app, rq, &code, out));
        }
        (Post, ["join", "options"]) => {
            return json(re, |out| account::join_options(app, r.body, out));
        }
        (Post, ["join"]) => {
            account::join(app, r.body)?;
            re.empty();
            return Ok(());
        }
        _ => {}
    }

    let c = app.claims(r.headers.token)?;
    let u = app.user(&c)?;
    // no answer is larger than the vault
    app.allow(u.bytes as usize + BODY * r.body.len())?;
    if r.method != Get {
        app.may_change(c.uid)?;
    }
    match (r.method, rest) {
        (Get, ["accounts", "revision-date"]) => {
            let rev = app.user(&c)?.rev;
            re.json(|out| {
                out.number(rev);
            });
            Ok(())
        }
        (Get, ["sync"]) => {
            let domains = query(r, "excludeDomains").is_none_or(|v| !v.eq_ignore_ascii_case("true"));
            json(re, |out| account::sync(app, &c, domains, out))
        }
        (_, ["ciphers", rest @ ..]) => ciphers(app, &c, r, rest, re),
        (_, ["folders", rest @ ..]) => folders(app, &c, r, rest, re),

        (Get, ["accounts", "profile"]) => json(re, |out| account::profile(app, &c, out)),
        (Put | Post, ["accounts", "profile"]) => {
            json(re, |out| account::set_profile(app, &c, r.body, false, out))
        }
        (Put, ["accounts", "avatar"]) => json(re, |out| account::set_profile(app, &c, r.body, true, out)),
        (Get, ["accounts", "keys"]) => json(re, |out| account::keys(app, &c, out)),
        (Get, ["accounts", "code"]) => {
            re.json(|out| account::show_code(app, &c, out));
            Ok(())
        }
        (Post, ["accounts", "request-otp"]) => {
            re.empty();
            Ok(())
        }
        (Post, ["accounts", "verify-otp"]) => {
            account::check_code(app, &c, r.body)?;
            re.empty();
            Ok(())
        }
        (Delete, ["accounts"]) => {
            account::leave(app, &c)?;
            re.empty();
            Ok(())
        }

        (Get, ["webauthn"]) => json(re, |out| account::passkeys(app, &c, out)),
        (Post, ["webauthn", "options"]) => json(re, |out| account::add_passkey_options(app, &c, out)),
        (Post, ["webauthn"]) => {
            account::add_passkey(app, &c, r.body)?;
            re.empty();
            Ok(())
        }
        (Delete, ["webauthn", id]) => {
            account::drop_passkey(app, &c, parse_uuid(id).ok_or(NOT_FOUND)?)?;
            re.empty();
            Ok(())
        }

        (Get, ["auth-requests"] | ["auth-requests", "pending"]) => {
            json(re, |out| account::pending(app, &c, out))
        }
        (Get, ["auth-requests", id]) => {
            let rq = parse_uuid(id).ok_or(NOT_FOUND)?;
            json(re, |out| account::ask(app, &c, rq, out))
        }
        (Put, ["auth-requests", id]) => {
            let rq = parse_uuid(id).ok_or(NOT_FOUND)?;
            let mut body = Vec::new();
            account::answer(app, &c, rq, r.body, &mut body)?;
            re.json(|out| out.extend_from_slice(&body));
            Ok(())
        }

        (Get, ["devices"]) => json(re, |out| account::devices(app, &c, out)),
        (Get, ["devices", "identifier", id] | ["devices", id]) => {
            let dev = parse_uuid(id).ok_or(NOT_FOUND)?;
            json(re, |out| account::device(app, &c, dev, out))
        }
        (Put | Post, ["devices", "identifier", _, "token"]) => {
            account::set_address(app, &c, r.body)?;
            re.empty();
            Ok(())
        }
        (Put | Post, ["devices", "identifier", _, "clear-token"]) => {
            account::clear_address(app, &c);
            re.empty();
            Ok(())
        }
        // browsers hear through their socket
        (Put | Post, ["devices", "identifier", _, "web-push-auth"]) => {
            re.empty();
            Ok(())
        }
        (Post, ["devices", id, "deactivate"]) | (Delete, ["devices", id]) => {
            account::drop_device(app, &c, parse_uuid(id).ok_or(NOT_FOUND)?)?;
            re.empty();
            Ok(())
        }

        (Get, ["settings", "domains"]) => {
            re.json(|out| {
                out.raw(account::DOMAINS);
            });
            Ok(())
        }
        // features this server leaves out, as an account without them looks
        (Get, ["collections" | "policies" | "organizations" | "sends" | "tasks" | "plans"])
        | (Get, ["emergency-access", "trusted" | "granted"]) => {
            re.json(|out| {
                out.raw(EMPTY_LIST);
            });
            Ok(())
        }
        // apps offer these to everyone, so the refusal has to say why
        (_, ["sends", ..]) => Err(Refusal(400, "This server does not support Send.")),
        _ => Err(NOT_FOUND),
    }
}

fn ciphers(app: &mut App, c: &Claims, r: &Request, rest: &[&str], re: &mut Reply) -> Answer {
    use Method::{Delete, Get, Post, Put};

    let many = |app: &mut App, mark: fn(u128) -> Mark| -> Answer<Vec<u128>> {
        let (ids, folder) = ids(r.body)?;
        vault::mark(app, c, &ids, mark(folder))?;
        Ok(ids)
    };
    let changed = match (r.method, rest) {
        (Get, []) => {
            return json(re, |out| {
                out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
                let u = app.user(c)?;
                vault::put_ciphers(out, u, vault::ciphers(u));
                out.raw("}");
                Ok(())
            });
        }
        (Post, []) => Some(vault::create(app, c, r.body)?),
        (Post, ["create"]) => {
            let sent: Created = serde_json::from_slice(r.body).map_err(|_| UNREADABLE)?;
            Some(vault::create(app, c, sent.cipher.get().as_bytes())?)
        }
        (Post, ["import"]) => {
            vault::import(app, c, r.body)?;
            None
        }
        (Put, ["delete"]) => {
            many(app, |_| Mark::Trash)?;
            None
        }
        (Put | Post, ["move"]) => {
            many(app, Mark::Move)?;
            None
        }
        (Put, [verb @ ("restore" | "archive" | "unarchive")]) => {
            let ids = many(
                app,
                match *verb {
                    "restore" => |_| Mark::Restore,
                    "archive" => |_| Mark::Archive,
                    _ => |_| Mark::Unarchive,
                },
            )?;
            return json(re, |out| {
                out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
                let u = app.user(c)?;
                let found = ids.iter().filter_map(|id| Some((*id, u.items.get(*id)?)));
                vault::put_ciphers(out, u, found);
                out.raw("}");
                Ok(())
            });
        }
        (Delete, []) | (Post, ["delete"]) => {
            vault::erase(app, c, &ids(r.body)?.0)?;
            None
        }
        (_, [id, rest @ ..]) => {
            let id = parse_uuid(id).ok_or(NOT_FOUND)?;
            match (r.method, rest) {
                (Get, [] | ["details"]) => {}
                (Put | Post, []) => vault::update(app, c, id, r.body)?,
                (Put | Post, ["partial"]) => {
                    let p: Partial = serde_json::from_slice(r.body).map_err(|_| UNREADABLE)?;
                    vault::mark(app, c, &[id], Mark::Partial(folder(p.folder_id)?, p.favorite))?;
                }
                (Put, ["delete"]) => {
                    vault::mark(app, c, &[id], Mark::Trash)?;
                    re.empty();
                    return Ok(());
                }
                (Put, ["restore"]) => vault::mark(app, c, &[id], Mark::Restore)?,
                (Put, ["archive"]) => vault::mark(app, c, &[id], Mark::Archive)?,
                (Put, ["unarchive"]) => vault::mark(app, c, &[id], Mark::Unarchive)?,
                (_, ["attachment", rest @ ..]) => return attachment(app, c, id, r, rest, re),
                (Delete, []) | (Post, ["delete"]) => {
                    vault::erase(app, c, &[id])?;
                    re.empty();
                    return Ok(());
                }
                _ => return Err(NOT_FOUND),
            }
            Some(id)
        }
        _ => return Err(NOT_FOUND),
    };
    match changed {
        Some(id) => json(re, |out| vault::show(app, c, id, out)),
        None => {
            re.empty();
            Ok(())
        }
    }
}

/// The contents come and go outside this: `upload`, and `file::follow`.
fn attachment(app: &mut App, c: &Claims, cipher: u128, r: &Request, rest: &[&str], re: &mut Reply) -> Answer {
    use Method::{Delete, Get, Post};

    let file = |id: &str| parse_uuid(id).ok_or(NOT_FOUND);
    match (r.method, rest) {
        (Post, ["v2"]) => {
            let file = file::add(app, c, cipher, r.body)?;
            json(re, |out| file::show_new(app, c, cipher, file, out))
        }
        (Get, [id]) => json(re, |out| file::show(app, c, cipher, file(id)?, out)),
        (Delete, [id]) | (Post, [id, "delete"]) => {
            file::remove(app, c, cipher, file(id)?)?;
            json(re, |out| {
                out.raw(r#"{"object":"deleteAttachment","cipher":"#);
                vault::show(app, c, cipher, out)?;
                out.raw("}");
                Ok(())
            })
        }
        _ => Err(NOT_FOUND),
    }
}

fn folders(app: &mut App, c: &Claims, r: &Request, rest: &[&str], re: &mut Reply) -> Answer {
    use Method::{Delete, Get, Post, Put};

    let id = match (r.method, rest) {
        (Get, []) => {
            return json(re, |out| {
                out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
                out.list(vault::folders(app.user(c)?), |out, (id, item)| vault::put_folder(out, id, item))
                    .raw("}");
                Ok(())
            });
        }
        (Post, []) => vault::put_folder_name(app, c, None, r.body)?,
        (_, [id, rest @ ..]) => {
            let id = parse_uuid(id).ok_or(NOT_FOUND)?;
            match (r.method, rest) {
                (Get, []) => id,
                (Put | Post, []) => vault::put_folder_name(app, c, Some(id), r.body)?,
                (Delete, []) | (Post, ["delete"]) => {
                    vault::erase_folder(app, c, id)?;
                    re.empty();
                    return Ok(());
                }
                _ => return Err(NOT_FOUND),
            }
        }
        _ => return Err(NOT_FOUND),
    };
    json(re, |out| vault::show_folder(app, c, id, out))
}

/// Version the apps compare features against.
const VERSION: &str = "2026.10.1";

fn config(app: &App, out: &mut Vec<u8>) {
    let o = &app.site.origin;
    out.raw(r#"{"object":"config","version":"#).text(VERSION);
    out.raw(r#","gitHash":"","server":{"name":"Nuthatch","url":"https://github.com/BTreeMap/Nuthatch"}"#);
    out.raw(r#","settings":{"disableUserRegistration":true,"suppressOnboardingInterstitials":true}"#);
    out.raw(r#","environment":{"cloudRegion":null,"vault":"#).text(o);
    out.raw(r#","api":"#).text(&format!("{o}/api")).raw(r#","identity":"#).text(&format!("{o}/identity"));
    out.raw(r#","notifications":"#).text(&format!("{o}/notifications")).raw(r#","sso":""}"#);
    out.raw(r#","push":{"pushTechnology":0,"vapidPublicKey":null},"communication":null"#);
    // the Health tab: weak, reused and leaked passwords, worked out in the app; and the phishing blocker, whose list
    // the extension gets from Bitwarden
    out.raw(r#","featureStates":{"pm-35928-premium-user-health-reports":true,"phishing-detection":true}}"#);
}
