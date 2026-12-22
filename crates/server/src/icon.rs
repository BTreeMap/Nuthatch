//! Pictures of websites. The apps ask this server, which sends them on to one that has them.

use crate::app::App;
use crate::http::Reply;
use crate::json::Put;

/// Bitwarden's, which its own apps use for accounts there.
pub const SERVICE: &str = "https://icons.bitwarden.net";

const GLOBE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#808080" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/></svg>"##;

/// Last labels of names that mean something only inside a network.
const INSIDE: [&str; 12] = [
    "arpa",
    "corp",
    "home",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "onion",
    "private",
];

/// Whether others may hear of this name. `vault`: this server's own hostname; its neighbours are most likely
/// services of whoever runs it.
fn public(host: &str, vault: &str) -> bool {
    let labels = || host.split('.');
    let plain =
        |label: &str| !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let last = labels().next_back().unwrap_or_default();
    let home = vault.split_once('.').map(|(_, rest)| rest).filter(|rest| rest.contains('.')).unwrap_or(vault);
    host.len() <= 253
        && host.contains('.')
        && labels().all(plain)
        // the last label of an IPv4 address is a number
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !INSIDE.contains(&last)
        && host.strip_suffix(home).is_none_or(|rest| !rest.is_empty() && !rest.ends_with('.'))
}

pub fn show(app: &App, host: &str, re: &mut Reply) {
    let host = host.to_ascii_lowercase();
    match &app.icons {
        Some(service) if public(&host, &app.site.rp_id) => {
            let to = format!("location: {service}/{host}/icon.png");
            // a day, so that a change of mind reaches the apps
            re.write(302, "", &["cache-control: max-age=86400", "referrer-policy: no-referrer", &to], |_| {});
        }
        _ => re.write(200, "image/svg+xml", &["cache-control: max-age=86400"], |out| {
            out.raw(GLOBE);
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_names_stay_here() {
        let told = |host| public(host, "vault.example.org");
        for host in
            ["github.com", "a-b.co.uk", "xn--bcher-kva.example", "example.com", "notexample.org", "1.fm"]
        {
            assert!(told(host), "{host}");
        }
        for host in [
            "nas",
            "router.lan",
            "nas.home.arpa",
            "printer.local",
            "db.corp",
            "10.0.0.1",
            "127.1",
            "::1",
            "[::1]",
            "example.org",
            "vault.example.org",
            "nas.example.org",
            "a.b.example.org",
            "",
            ".",
            "a..b",
            ".com",
            "a.com.",
            "a.com/..",
            "a.com%0d%0ax",
            "a.com?x",
            "a b.com",
            "bücher.example",
        ] {
            assert!(!told(host), "{host}");
        }
        assert!(!told(&format!("{}.com", "a.".repeat(130))));
        // a vault right under a public ending keeps only its own names
        assert!(public("github.com", "vault.com") && !public("nas.vault.com", "vault.com"));
        assert!(public("github.com", "localhost"));
    }
}
