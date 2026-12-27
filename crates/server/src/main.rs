mod account;
mod api;
mod app;
mod db;
mod file;
mod http;
mod hub;
mod icon;
mod json;
mod memory;
mod net;
mod page;
mod parts;
mod phone;
mod reader;
mod store;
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

/// Version of this commit, `0.1.0-20261226-1a2b3c4`, set by CI. Without it, number alone.
const VERSION: &str = match option_env!("BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

const USAGE: &str = "\
Commands
  nuthatch serve
      Runs the server.
  nuthatch invite EMAIL [DAYS]
      Prints a link that creates an account for this email address. It works for 7 days unless you give another number.
  nuthatch --version
      Prints the version.

Required variables
  DATABASE_URL             A PostgreSQL 18 or later, such as postgres://user:password@host:5432/database.
  NUTHATCH_ORIGIN          The public URL, such as https://vault.example.org. Passkeys work only for its hostname.
  NUTHATCH_SERVER_SECRET   At least 32 characters. The server signs sessions and invitations with it.

Optional variables
  NUTHATCH_ICONS           Where apps get website icons. The default is https://icons.bitwarden.net. Set it to off to
                           show the same icon for every website.
  NUTHATCH_PUSH_ID         With an installation ID and key from https://bitwarden.com/host, the server tells phones of
  NUTHATCH_PUSH_KEY        changes through Bitwarden's push relay.
  NUTHATCH_PUSH_RELAY      The relay. The default is https://push.bitwarden.com. For an ID from the EU region, use
                           https://api.bitwarden.eu.
  NUTHATCH_PUSH_IDENTITY   Where the server signs in to the relay. The default is https://identity.bitwarden.com. For
                           the EU region, use https://identity.bitwarden.eu.
  NUTHATCH_MEMORY          Megabytes of memory the server may use. The default is 2048, and the least is 192. The
                           server takes only what it needs. A vault can have an eighth of this, up to 256 MB.
  NUTHATCH_LISTEN          The address the server listens on. The default is [::]:8080.";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => serve(),
        ["invite", email] => invite(email, 7),
        ["invite", email, days] => {
            invite(email, days.parse().context("the number of days must be a number")?)
        }
        ["--version"] => {
            println!("nuthatch {VERSION}");
            Ok(())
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
        bail!(
            "NUTHATCH_SERVER_SECRET must have at least 32 characters. This makes one: openssl rand -base64 33"
        );
    }
    Ok(secret)
}

fn site() -> Result<Site> {
    let origin = var("NUTHATCH_ORIGIN")?;
    // as browsers write it: lower case, no default port
    let mut origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let port = if origin.starts_with("https:") { ":443" } else { ":80" };
    if let Some(short) = origin.strip_suffix(port) {
        origin.truncate(short.len());
    }
    let host = origin.split_once("://").filter(|(scheme, rest)| {
        // browsers offer passkeys on https and localhost only
        let local = *rest == "localhost" || rest.starts_with("localhost:");
        (*scheme == "https" || *scheme == "http" && local)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b))
    });
    let Some((_, rest)) = host else {
        bail!("NUTHATCH_ORIGIN must be an https URL without a path, such as https://vault.example.org");
    };
    let rp_id = rest.split(':').next().unwrap_or(rest).to_owned();
    Ok(Site { origin, rp_id })
}

fn limit() -> Result<usize> {
    let Ok(limit) = var("NUTHATCH_MEMORY") else { return Ok(memory::USUAL) };
    let limit = limit.parse().ok().filter(|mb| (memory::FEWEST..=1 << 20).contains(mb));
    limit.with_context(|| {
        format!("NUTHATCH_MEMORY must be a number of megabytes, at least {}", memory::FEWEST)
    })
}

/// None: globe for every website.
fn icons() -> Result<Option<String>> {
    let Ok(service) = var("NUTHATCH_ICONS") else { return Ok(Some(icon::SERVICE.to_owned())) };
    if service == "off" {
        return Ok(None);
    }
    let service = service.trim_end_matches('/');
    let web = service.starts_with("https://") || service.starts_with("http://");
    if !web || !service.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("NUTHATCH_ICONS must be a URL, such as {}, or the word off", icon::SERVICE);
    }
    Ok(Some(service.to_owned()))
}

/// None: phones look for changes themselves.
fn push() -> Result<Option<phone::Account>> {
    let (id, key) = match (var("NUTHATCH_PUSH_ID"), var("NUTHATCH_PUSH_KEY")) {
        (Err(_), Err(_)) => return Ok(None),
        (id, key) => (id?, key?),
    };
    if text::parse_uuid(&id).is_none() {
        bail!("NUTHATCH_PUSH_ID must be an installation ID from https://bitwarden.com/host");
    }
    // key goes there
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
    let (site, secret, icons, push, limit) = (site()?, secret()?, icons()?, push()?, limit()?);
    let database = nuthatch_postgres::Target::parse(&var("DATABASE_URL")?)
        .context("DATABASE_URL must have the form postgres://user:password@host:5432/database")?;
    let store = store::Store::open(&database)?;
    let listener = match var("NUTHATCH_LISTEN") {
        Ok(listen) => TcpListener::bind(&listen).with_context(|| format!("cannot listen on {listen}"))?,
        // [::] takes IPv4 too, but fails on host without IPv6
        Err(_) => TcpListener::bind(
            &[(Ipv6Addr::UNSPECIFIED, 8080).into(), (Ipv4Addr::UNSPECIFIED, 8080).into()][..],
        )
        .context("cannot listen on port 8080")?,
    };
    let listen = listener.local_addr()?;
    let mut app = app::App::new(secret.as_bytes(), site, memory::Limits::of(limit));
    app.icons = icons;
    app.phones = push.map(phone::Phones::start).transpose()?;
    eprintln!("nuthatch {VERSION} serving {} on {listen}, accounts: {}", app.site.origin, store.accounts);
    net::Loop::new(app, database, store, listener)?.run()
}
