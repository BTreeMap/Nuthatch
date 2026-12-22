mod account;
mod api;
mod app;
mod db;
mod file;
mod form;
mod http;
mod hub;
mod icon;
mod json;
mod net;
mod page;
mod parts;
mod pg;
mod phone;
mod text;
mod transfer;
mod vault;
mod webauthn;

use anyhow::{Context, Result, bail};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use webauthn::Site;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
nuthatch serve           run the server
nuthatch invite [days]   print an invitation link for one account (default: 7 days)

NUTHATCH_ORIGIN          public URL, such as https://vault.example.org; passkeys are bound to its hostname
NUTHATCH_SERVER_SECRET   at least 32 characters; signs tokens and invitations
DATABASE_URL             PostgreSQL 18 or later, such as postgres://user:password@host:5432/database
NUTHATCH_ICONS           where apps get website icons (default: https://icons.bitwarden.net), or off
NUTHATCH_LISTEN          listen address (default: [::]:8080)";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => serve(),
        ["invite", email] => invite(email, 7),
        ["invite", email, days] => {
            invite(email, days.parse().context("the number of days must be a number")?)
        }
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    }
}

fn var(name: &str) -> Result<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).with_context(|| format!("{name} is not set"))
}

fn secret() -> Result<String> {
    let secret = var("NUTHATCH_SERVER_SECRET")?;
    if secret.len() < 32 {
        bail!("NUTHATCH_SERVER_SECRET must have at least 32 characters (openssl rand -base64 33)");
    }
    Ok(secret)
}

fn site() -> Result<Site> {
    let origin = var("NUTHATCH_ORIGIN")?;
    let origin = origin.trim_end_matches('/').to_owned();
    let host = origin.split_once("://").filter(|(scheme, rest)| {
        // browsers offer passkeys on https, and on localhost for trying things out
        let local = *rest == "localhost" || rest.starts_with("localhost:");
        (*scheme == "https" || *scheme == "http" && local)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b))
    });
    let Some((_, rest)) = host else {
        bail!(
            "NUTHATCH_ORIGIN must be a lowercase https URL without a path, such as https://vault.example.org"
        );
    };
    let rp_id = rest.split(':').next().unwrap_or(rest).to_owned();
    Ok(Site { origin, rp_id })
}

/// None: the apps show a globe for every website.
fn icons() -> Result<Option<String>> {
    let Ok(service) = var("NUTHATCH_ICONS") else { return Ok(Some(icon::SERVICE.to_owned())) };
    if service == "off" {
        return Ok(None);
    }
    let service = service.trim_end_matches('/');
    let web = service.starts_with("https://") || service.starts_with("http://");
    if !web || !service.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("NUTHATCH_ICONS must be off or a URL, such as {}", icon::SERVICE);
    }
    Ok(Some(service.to_owned()))
}

/// None: phones look for changes by themselves.
fn push() -> Result<Option<phone::Account>> {
    let (id, key) = match (var("NUTHATCH_PUSH_ID"), var("NUTHATCH_PUSH_KEY")) {
        (Err(_), Err(_)) => return Ok(None),
        (id, key) => (id?, key?),
    };
    if text::parse_uuid(&id).is_none() {
        bail!("NUTHATCH_PUSH_ID must be an installation ID from https://bitwarden.com/host");
    }
    // the key goes there
    let url = |name: &str, default: &str| {
        let url = var(name).unwrap_or_else(|_| default.to_owned()).trim_end_matches('/').to_owned();
        if !url.starts_with("https://") && !url.starts_with("http://127.0.0.1:") {
            bail!("{name} must be an https URL, such as {default}");
        }
        Ok(url)
    };
    let relay = url("NUTHATCH_PUSH_RELAY", "https://push.bitwarden.com")?;
    let identity = url("NUTHATCH_PUSH_IDENTITY", "https://identity.bitwarden.com")?;
    Ok(Some(phone::Account { id, key, relay, identity }))
}

fn invite(email: &str, days: u64) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let until = (now + Duration::from_secs(days * 86_400)).as_millis() as u64;
    let keys = app::Keys::new(secret()?.as_bytes());
    let link = account::invite(&site()?.origin, &keys, email, until);
    println!("{}", link.with_context(|| format!("{email} is not an email address"))?);
    Ok(())
}

fn serve() -> Result<()> {
    let (site, secret, icons, push) = (site()?, secret()?, icons()?, push()?);
    let database = pg::Target::parse(&var("DATABASE_URL")?)
        .context("DATABASE_URL must have the form postgres://user:password@host:5432/database")?;
    let (db, engine) = db::Db::open(&database)?;
    let parts = parts::Parts::open(&database, &file::known(engine.state()))?;
    let listener = match var("NUTHATCH_LISTEN") {
        Ok(listen) => TcpListener::bind(&listen).with_context(|| format!("cannot listen on {listen}"))?,
        // [::] takes IPv4 too, except on hosts without IPv6
        Err(_) => TcpListener::bind(
            &[(Ipv6Addr::UNSPECIFIED, 8080).into(), (Ipv4Addr::UNSPECIFIED, 8080).into()][..],
        )
        .context("cannot listen on port 8080")?,
    };
    let listen = listener.local_addr()?;
    let mut app = app::App::new(engine, secret.as_bytes(), site);
    app.icons = icons;
    app.phones = push.map(phone::Phones::start).transpose()?;
    eprintln!(
        "nuthatch {} serving {} on {listen}, accounts: {}",
        env!("CARGO_PKG_VERSION"),
        app.site.origin,
        app.emails.len()
    );
    net::Loop::new(app, db, parts, listener)?.run()
}
