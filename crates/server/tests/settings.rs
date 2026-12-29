//! Settings from environment: many ways to write a right one, and a wrong one stops the start.

mod common;

use common::*;

#[test]
fn a_wrong_setting_stops_the_start_and_is_named() {
    let mut s = Server::new();
    for (name, value) in [
        ("DATABASE_URL", ""),
        ("NUTHATCH_SERVER_SECRET", "31 characters are one too few.."),
        ("NUTHATCH_ORIGIN", ""),
        ("NUTHATCH_ORIGIN", "vault.example.org"),
        ("NUTHATCH_ORIGIN", "http://vault.example.org"),
        ("NUTHATCH_ORIGIN", "ftp://localhost"),
        ("NUTHATCH_ORIGIN", "https://"),
        ("NUTHATCH_ORIGIN", "https://vault.example.org/path"),
        ("NUTHATCH_ORIGIN", "https://vault example.org"),
        ("NUTHATCH_MEMORY", "191"),
        ("NUTHATCH_MEMORY", "much"),
        ("NUTHATCH_ICONS", "icons.example.org"),
        ("NUTHATCH_ICONS", "https://icons example.org"),
        ("NUTHATCH_PUSH_ID", "5e2c2ff8-9b8b-4e4c-8b8e-2f0d5a3a4b5c"),
        ("NUTHATCH_PUSH_KEY", "key"),
    ] {
        s.env = vec![(name, value.to_owned())];
        let said = s.try_boot().unwrap_err();
        // installation id and key come together
        let named = said.contains(name) || name.contains("PUSH") && said.contains("NUTHATCH_PUSH");
        assert!(named, "{name}={value}: {said}");
    }
    let mut push = |id: &str, relay: &str| {
        s.env = vec![
            ("NUTHATCH_PUSH_ID", id.to_owned()),
            ("NUTHATCH_PUSH_KEY", "key".to_owned()),
            ("NUTHATCH_PUSH_RELAY", relay.to_owned()),
        ];
        s.try_boot().unwrap_err()
    };
    assert!(push("mine", "https://push.example.org").contains("NUTHATCH_PUSH_ID"));
    let id = "5e2c2ff8-9b8b-4e4c-8b8e-2f0d5a3a4b5c";
    assert!(push(id, "http://push.example.org").contains("NUTHATCH_PUSH_RELAY"));
    s.env = vec![("NUTHATCH_SERVER_SECRET", "32 characters are just enough...".to_owned())];
    s.boot();
}

#[test]
fn it_tells_its_version() {
    let said = String::from_utf8(Server::new().command_line(&["--version"]).stdout).unwrap();
    assert!(said.starts_with("nuthatch ") && said.split_whitespace().count() == 2, "{said}");
}

/// Passkeys are bound to the host in it, and browsers write that in one way only.
#[test]
fn an_origin_may_be_written_in_many_ways() {
    let mut s = Server::new();
    // longest name DNS allows
    let long = [&*"a".repeat(63), &"b".repeat(63), &"c".repeat(63), &"d".repeat(61)].join(".");
    for (value, origin, host) in [
        (" https://Vault.Example.org/ ", "https://vault.example.org", "vault.example.org"),
        ("https://vault.example.org:443", "https://vault.example.org", "vault.example.org"),
        ("https://vault.example.org:8443", "https://vault.example.org:8443", "vault.example.org"),
        ("http://localhost", "http://localhost", "localhost"),
        ("http://localhost:8080/", "http://localhost:8080", "localhost"),
        (&format!("https://{long}"), &format!("https://{long}"), &long),
    ] {
        s.env = vec![("NUTHATCH_ORIGIN", value.to_owned())];
        s.boot();
        let mut http = Http::new(s.port);
        let config = http.call("GET", "/api/config", &[], b"").ok().json();
        assert_eq!(config["environment"]["vault"], *origin, "{value}");
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        assert_eq!(options["options"]["rpId"], *host, "{value}");
        s.kill();
    }
}
