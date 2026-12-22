mod account;
mod api;
mod app;
mod disk;
mod http;
mod hub;
mod json;
mod net;
mod page;
mod text;
mod vault;
mod webauthn;

use anyhow::{Context, Result, bail};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use webauthn::Site;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
nuthatch serve           run the server
nuthatch invite [days]   print a link that makes one account (7 days unless given)

NUTHATCH_ORIGIN          address people type, such as https://vault.example.org; passkeys belong to it forever
NUTHATCH_SERVER_SECRET   32 characters or more; signs tokens and invitations
NUTHATCH_DATA            directory for the log (default /data)
NUTHATCH_LISTEN          address and port (default: port 8080 on every address)";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => serve(),
        ["invite"] => invite(7),
        ["invite", days] => invite(days.parse().context("days must be a number")?),
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    }
}

fn var(name: &str) -> Result<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).with_context(|| format!("set {name}"))
}

fn secret() -> Result<String> {
    let secret = var("NUTHATCH_SERVER_SECRET")?;
    if secret.len() < 32 {
        bail!("NUTHATCH_SERVER_SECRET must have 32 characters or more; try: openssl rand -base64 33");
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
        bail!("NUTHATCH_ORIGIN must look like https://vault.example.org, in lower case and without a path");
    };
    let rp_id = rest.split(':').next().unwrap_or(rest).to_owned();
    Ok(Site { origin, rp_id })
}

fn invite(days: u64) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let until = (now + Duration::from_secs(days * 86_400)).as_millis() as u64;
    println!("{}", account::invite(&site()?.origin, &app::Keys::new(secret()?.as_bytes()), until));
    Ok(())
}

fn serve() -> Result<()> {
    let (site, secret) = (site()?, secret()?);
    let dir = PathBuf::from(var("NUTHATCH_DATA").unwrap_or_else(|_| "/data".into()));
    let (disk, engine) = disk::Disk::open(&dir)?;
    let listener = match var("NUTHATCH_LISTEN") {
        Ok(listen) => TcpListener::bind(&listen).with_context(|| format!("listen on {listen}"))?,
        // [::] takes IPv4 too, except on hosts without IPv6
        Err(_) => TcpListener::bind(
            &[(Ipv6Addr::UNSPECIFIED, 8080).into(), (Ipv4Addr::UNSPECIFIED, 8080).into()][..],
        )
        .context("listen on port 8080")?,
    };
    let listen = listener.local_addr()?;
    let app = app::App::new(engine, secret.as_bytes(), site);
    eprintln!(
        "nuthatch {} for {} on {listen}: {} accounts",
        env!("CARGO_PKG_VERSION"),
        app.site.origin,
        app.emails.len()
    );
    net::Loop::new(app, disk, listener)?.run()
}
