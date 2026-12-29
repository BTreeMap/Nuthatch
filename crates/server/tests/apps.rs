//! What app sees, against real binary.

mod common;

use common::*;
use serde_json::{Value, json};
use std::io::Write;

const HELLO: &[u8] = b"{}\x1e";

#[test]
fn join_sign_in_and_sync() {
    let s = Server::start();
    let key = join(&s, " Joe@Example.org ");
    let mut app = App::login(&s, &key, 1);
    let option = app.login["UserDecryptionOptions"]["WebAuthnPrfOption"].clone();
    assert_eq!(option["EncryptedUserKey"], wrapped()["encryptedUserKey"]);
    assert_eq!(app.login["AccountKeys"], account_keys());
    let sync = app.sync();
    assert_eq!(sync["profile"]["email"], "joe@example.org");
    assert_eq!(sync["profile"]["accountKeys"], account_keys());
    assert_eq!(sync["ciphers"], json!([]));
    assert_eq!(sync["userDecryption"]["userKeyId"], "a1b2");
    assert_eq!(sync["userDecryption"]["webAuthnPrfOptions"][0]["credentialId"], option["CredentialId"]);
}

#[test]
fn an_invitation_makes_one_account() {
    let s = Server::start();
    let mut http = Http::new(s.port);
    let mut join = |(invite, email): &(String, String)| {
        let body = json!({"invite": invite, "email": email}).to_string();
        let options = http.call("POST", "/api/join/options", &[], body.as_bytes());
        if options.status != 200 {
            return options;
        }
        let options = options.json();
        let key = Passkey::new(vec![0; 16]);
        let body = json!({
            "invite": invite, "email": email, "keys": keys(),
            "passkey": new_passkey(&key, &options["options"]),
        });
        http.call("POST", "/api/join", &[], body.to_string().as_bytes())
    };
    let first = s.invite(" Joe+1@Example.org ");
    assert_eq!(first.1, "joe+1@example.org");
    // link made before: address has its account by then
    let second = s.invite("joe+1@example.org");
    join(&first).ok();
    for link in [&first, &second] {
        let again = join(link);
        assert_eq!((again.status, again.message().contains("already exists")), (400, true));
    }
    let (invite, email) = s.invite("anna@example.org");
    let mut forged = invite.clone().into_bytes();
    forged[20] ^= 1;
    for (invite, email) in [
        (invite.clone(), "ben@example.org".to_owned()),
        (invite.clone(), "Anna@example.org".to_owned()),
        (invite.clone(), String::new()),
        (String::from_utf8(forged).unwrap(), email.clone()),
        (String::new(), email.clone()),
    ] {
        let refused = join(&(invite, email));
        assert_eq!((refused.status, refused.message().contains("invalid or has expired")), (400, true));
    }
    join(&(invite, email)).ok();
    for bad in ["", "anna", "@example.org", "anna@", "an na@example.org", "anna@example.org\n"] {
        let out = s.command_line(&["invite", bad]);
        assert_eq!(
            (out.status.success(), out.stdout.is_empty()),
            (bad.ends_with('\n'), !bad.ends_with('\n')),
            "{bad:?}"
        );
    }
    let expired = s.command_line(&["invite", "ben@example.org", "0"]).stdout;
    let link = String::from_utf8(expired).unwrap();
    let invite = link.split("#invite=").nth(1).unwrap().split('&').next().unwrap().to_owned();
    assert_eq!(join(&(invite, "ben@example.org".into())).status, 400);
}

#[test]
fn a_passkey_response_works_once_and_only_as_made() {
    let s = Server::start();
    let mut key = join(&s, "a@example.org");
    let mut http = Http::new(s.port);
    let from = |key: &Passkey, o: &Value, origin: &str| login_body_at(key, o, &device_id(1), "2", origin);
    let options =
        |http: &mut Http| http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").json();
    let send = |http: &mut Http, body: &[u8]| http.call("POST", "/identity/connect/token", &[], body).status;

    let o = options(&mut http);
    let body = login_body(&key, &o, &device_id(1), "2");
    assert_eq!(send(&mut http, &body), 200);
    let again = http.call("POST", "/identity/connect/token", &[], &body);
    assert_eq!((again.status, again.message().contains("passkey")), (400, true), "replayed");

    let o = options(&mut http);
    key.flags = 1;
    assert_eq!(send(&mut http, &login_body(&key, &o, &device_id(1), "2")), 400, "user not verified");
    key.flags = 5;
    for origin in ["https://evil.example.org", "https://x.vault.example.org", "chrome-extension://aaaa"] {
        assert_eq!(send(&mut http, &from(&key, &o, origin)), 400, "{origin}");
    }
    let mut o2 = o.clone();
    o2["options"]["rpId"] = json!("example.org");
    assert_eq!(send(&mut http, &login_body(&key, &o2, &device_id(1), "2")), 400, "another rp id");
    let mut stranger = Passkey::new(key.user.clone());
    stranger.id = key.id.clone();
    assert_eq!(send(&mut http, &login_body(&stranger, &o, &device_id(1), "2")), 400, "another key");
    o2 = o.clone();
    o2["options"]["challenge"] = json!("AAAA");
    assert_eq!(send(&mut http, &login_body(&key, &o2, &device_id(1), "2")), 400, "not our challenge");
    assert_eq!(send(&mut http, &login_body(&key, &o, &device_id(1), "2")), 200, "the extension");
    let o = options(&mut http);
    let body = from(&key, &o, ORIGIN);
    assert_eq!((send(&mut http, &body), send(&mut http, &body)), (200, 400), "the account page, once");
}

#[test]
fn no_password_ever_signs_in() {
    let s = Server::start();
    join(&s, "a@example.org");
    let mut http = Http::new(s.port);
    let device = device_id(1);
    for extra in [("x", "y"), ("authRequest", "00000000-0000-0000-0000-000000000000")] {
        let body = form(&[
            ("grant_type", "password"),
            ("username", "a@example.org"),
            ("password", "hunter2"),
            ("deviceIdentifier", &device),
            extra,
        ]);
        assert_eq!(http.call("POST", "/identity/connect/token", &[], &body).status, 400);
    }
}

/// Server reads keys again whenever it shows account.
#[test]
fn nobody_joins_with_keys_that_cannot_be_read() {
    let s = Server::start();
    let mut http = Http::new(s.port);
    let (invite, email) = s.invite("a@example.org");
    let who = json!({"invite": invite, "email": email});
    let options = http.call("POST", "/api/join/options", &[], who.to_string().as_bytes()).ok().json();
    let user = options["options"]["user"]["id"].as_str().unwrap();
    let key = Passkey::new(
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, user).unwrap(),
    );
    let mut join_with = |keys: Value, passkey: Value| {
        let mut body = who.clone();
        (body["keys"], body["passkey"]) = (keys, passkey);
        http.call("POST", "/api/join", &[], body.to_string().as_bytes()).status
    };
    let good = keys();
    for member in wrapped().as_object().unwrap().keys() {
        let mut passkey = new_passkey(&key, &options["options"]);
        passkey.as_object_mut().unwrap().remove(member);
        assert_eq!(join_with(good.clone(), passkey), 400, "without {member}");
    }
    let mut join = |keys: Value| join_with(keys, new_passkey(&key, &options["options"]));
    for (member, bad) in
        [("userKeyId", Value::Null), ("accountKeys", Value::Null), ("accountKeys", json!({}))]
    {
        let mut keys = good.clone();
        keys[member] = bad;
        assert_eq!(join(keys), 400, "{member}");
    }
    assert_eq!(join(json!([])), 400);
    assert_eq!(join(good), 200);
    assert_eq!(App::login(&s, &key, 1).sync()["profile"]["email"], email);
}

/// They open backups, so none may be lost or another passkey's.
#[test]
fn the_page_gets_back_the_keys_it_made_for_each_passkey() {
    let s = Server::start();
    let first = join(&s, "a@example.org");
    let account_key =
        |app: App| app.login["UserDecryptionOptions"]["WebAuthnPrfOption"]["WrappedAccountKey"].clone();
    let mut page = App::page(&s, &first);
    let options = page.call("POST", "/api/webauthn/options", Value::Null).ok().json();
    let second = Passkey::new(first.user.clone());
    let mut new = new_passkey(&second, &options["options"]);
    (new["wrappedAccountKey"], new["wrappedPasskeyKey"]) = (json!("1.YWNjb3VudCAy"), json!("1.cGFzc2tleSAy"));
    page.call("POST", "/api/webauthn", new.clone()).ok();

    let id =
        |key: &Passkey| base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &key.id);
    let list = page.get("/api/webauthn")["data"].clone();
    for (key, made) in [(&first, wrapped()), (&second, new)] {
        let listed = list.as_array().unwrap().iter().find(|p| p["credentialId"] == id(key)).unwrap();
        assert_eq!(listed["wrappedPasskeyKey"], made["wrappedPasskeyKey"]);
        assert_eq!(account_key(App::page(&s, key)), made["wrappedAccountKey"]);
        assert_eq!(account_key(App::login(&s, key, 1)), Value::Null, "apps have no use for it");
    }
}

/// Its token is good for an hour, but whose session it names is over.
#[test]
fn a_device_signed_out_gets_nothing_more() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut a, mut b) = (App::login(&s, &key, 1), App::login(&s, &key, 2));
    let item = b.call("POST", "/api/ciphers", cipher("a")).ok().json()["id"].clone();
    let path = format!("/api/ciphers/{}/attachment", item.as_str().unwrap());
    let about = json!({"key": null, "fileName": "2.f|n|m", "fileSize": 5});
    let file = b.call("POST", &format!("{path}/v2"), about).ok().json()["attachmentId"].clone();
    a.call("DELETE", &format!("/api/devices/{}", b.device), Value::Null).ok();

    let bearer = format!("Bearer {}", b.token);
    let hello = [
        ("authorization", &*bearer),
        ("upgrade", "websocket"),
        ("connection", "upgrade"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ];
    assert_eq!(b.http.call("GET", "/notifications/hub", &hello, b"").status, 503);
    let form = [("authorization", &*bearer), ("content-type", "multipart/form-data; boundary=x")];
    let path = format!("{path}/{}", file.as_str().unwrap());
    let body = b"--x\r\ncontent-disposition: form-data; name=\"data\"\r\n\r\nabcde\r\n--x--\r\n";
    assert_eq!(Http::new(s.port).call("POST", &path, &form, body).status, 503);
    assert_eq!(Http::new(s.port).call("GET", "/api/sync", &form[..1], b"").status, 503);
}

/// Anyone can send it, and server keeps it for a quarter of an hour.
#[test]
fn a_request_to_join_is_small_and_says_from_what_device() {
    let s = Server::start();
    join(&s, "a@example.org");
    let knock = |size: usize| {
        let body = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "k".repeat(size), "accessCode": "c"});
        Http::new(s.port).call("POST", "/api/auth-requests", &[], body.to_string().as_bytes()).status
    };
    assert_eq!((knock(4096), knock(4097)), (200, 400));
    let body = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "k", "accessCode": "c"}).to_string();
    // iPhone
    let phone = [("Device-Type", "1")];
    let asked = Http::new(s.port).call("POST", "/api/auth-requests", &phone, body.as_bytes()).ok().json();
    assert_eq!((&asked["requestDeviceTypeValue"], &asked["requestDeviceType"]), (&json!(1), &json!("iOS")));
}

/// More than RFC 5321 allows as a whole, and each part as long as it may be.
#[test]
fn a_long_address_is_one() {
    let s = Server::start();
    let long = format!("{}@{}", "a".repeat(64), "b".repeat(255));
    let mut app = App::login(&s, &join(&s, &long), 1);
    assert_eq!(app.sync()["profile"]["email"], long);
    assert!(!s.command_line(&["invite", &format!("{long}b")]).status.success());
}

/// Device chooses among the kinds on offer, and some computers make RSA keys only.
#[test]
fn passkeys_of_every_kind_on_offer_sign_in() {
    let s = Server::start();
    let first = join(&s, "a@example.org");
    let mut page = App::page(&s, &first);
    let options = |page: &mut App| {
        page.call("POST", "/api/webauthn/options", Value::Null).ok().json()["options"].clone()
    };
    let offered = options(&mut page)["pubKeyCredParams"].as_array().unwrap().clone();
    assert_eq!(offered.len(), 3);
    for kind in offered {
        let alg = kind["alg"].as_i64().unwrap();
        let key = Passkey::of(alg, first.user.clone());
        let new = new_passkey(&key, &options(&mut page));
        page.call("POST", "/api/webauthn", new).ok();
        App::login(&s, &key, 1);

        let mut other = Passkey::of(alg, first.user.clone());
        other.id = key.id.clone();
        let mut http = Http::new(s.port);
        let prompt = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        let forged = login_body(&other, &prompt, &device_id(1), "2");
        assert_eq!(http.call("POST", "/identity/connect/token", &[], &forged).status, 400, "{alg}");
    }
    let mut unknown = Passkey::new(first.user.clone());
    unknown.alg = -35;
    let new = new_passkey(&unknown, &options(&mut page));
    assert_eq!(page.call("POST", "/api/webauthn", new).status, 400, "not on offer");
}

/// Standard: 16 to 1,023 bytes, base64 without padding. More of either harms nobody.
#[test]
fn passkeys_have_ids_of_any_length() {
    let s = Server::start();
    let first = join(&s, "a@example.org");
    let mut app = App::page(&s, &first);
    for length in [8, 16, 1023, 2000] {
        let mut key = Passkey::new(first.user.clone());
        key.id = (0..length).map(|i| (i ^ length) as u8).collect();
        let options = app.call("POST", "/api/webauthn/options", Value::Null).ok().json();
        app.call("POST", "/api/webauthn", new_passkey(&key, &options["options"])).ok();

        let mut http = Http::new(s.port);
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        let mut said = key.assert_at(&options["options"], EXTENSION);
        let pad = |text: &Value| {
            let text = text.as_str().unwrap().to_owned();
            json!(format!("{text}{}", "=".repeat((4 - text.len() % 4) % 4)))
        };
        said["rawId"] = pad(&said["rawId"]);
        for part in said["response"].as_object_mut().unwrap().values_mut() {
            *part = pad(part);
        }
        let grant = form(&[
            ("grant_type", "webauthn"),
            ("deviceType", "2"),
            ("deviceIdentifier", &device_id(2)),
            ("token", options["token"].as_str().unwrap()),
            ("deviceResponse", &said.to_string()),
        ]);
        http.call("POST", "/identity/connect/token", &[], &grant).ok();
    }
    assert_eq!(app.again(&s).get("/api/webauthn")["data"].as_array().unwrap().len(), 5);
}

#[test]
fn old_apps_are_told_to_update() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut http = Http::new(s.port);
    let options = |http: &mut Http, version| {
        let version = [("Bitwarden-Client-Version", version)];
        http.call("GET", "/identity/accounts/webauthn/assertion-options", &version, b"")
    };
    let sign_in = |http: &mut Http, version, origin, client| {
        let options = options(http, "").ok().json();
        let body = String::from_utf8(login_body_at(&key, &options, &device_id(1), "2", origin)).unwrap();
        let body = body.replace("client_id=browser", client);
        let version = [("Bitwarden-Client-Version", version)];
        http.call("POST", "/identity/connect/token", &version, body.as_bytes())
    };
    let told = |answer: Answer| (answer.status, answer.message().contains("too old"));
    for version in ["2026.10.1", "2026.9.3", "2026.10", "2026", "2025.12.9", "new", "2026.x.3", "-1.0.0"] {
        assert_eq!(told(options(&mut http, version)), (400, true), "{version:?}, before its passkey");
        assert_eq!(
            told(sign_in(&mut http, version, EXTENSION, "client_id=browser")),
            (400, true),
            "{version:?}"
        );
    }
    assert_eq!(told(sign_in(&mut http, "", EXTENSION, "client_id=browser")), (400, true), "no version");
    for version in ["2026.10.2", "2026.10.10", "2026.11.0", "2027.1", "2027.1.0-beta"] {
        assert_eq!(options(&mut http, version).status, 200, "{version:?}, before its passkey");
        assert_eq!(sign_in(&mut http, version, EXTENSION, "client_id=browser").status, 200, "{version:?}");
    }
    assert_eq!(sign_in(&mut http, "", ORIGIN, "client_id=web").status, 200, "account page is no app");
}

/// PostgreSQL refuses text with NUL, and anyone can send one.
#[test]
fn what_is_no_address_belongs_to_nobody() {
    let s = Server::start();
    let mut http = Http::new(s.port);
    for email in
        ["nobody@example.org", "a\0b@example.org", "a b@example.org", "a", "@", "", &"é@".repeat(200)]
    {
        let knock =
            json!({"email": email, "deviceIdentifier": device_id(1), "publicKey": "k", "accessCode": "c"});
        let answer = http.call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes());
        assert_eq!((answer.status, answer.message().contains("no account")), (404, true), "{email:?}");
        let grant = form(&[
            ("grant_type", "password"),
            ("username", email),
            ("password", "c"),
            ("authRequest", &device_id(1)),
            ("deviceIdentifier", &device_id(1)),
        ]);
        let answer = http.call("POST", "/identity/connect/token", &[], &grant);
        assert_eq!((answer.status, answer.message().contains("not approved")), (400, true), "{email:?}");
    }
}

#[test]
fn another_device_joins_by_approval() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut laptop = App::login(&s, &key, 1);
    let mut phone = Http::new(s.port);
    let knock = json!({
        "email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "cGhvbmU=", "accessCode": "code", "type": 0,
    });
    let ask = phone
        .call("POST", "/api/auth-requests", &[("device-type", "1")], knock.to_string().as_bytes())
        .ok()
        .json();
    let id = ask["id"].as_str().unwrap().to_owned();
    let look = format!("/api/auth-requests/{id}/response?code=code");
    assert_eq!(phone.call("GET", &look, &[], b"").ok().json()["requestApproved"], false);
    assert_eq!(phone.call("GET", &format!("{look}x"), &[], b"").status, 404);

    let grant = form(&[
        ("grant_type", "password"),
        ("username", "a@example.org"),
        ("password", "code"),
        ("authRequest", &id),
        ("deviceIdentifier", &device_id(2)),
        ("deviceType", "1"),
        ("deviceName", "iPhone"),
    ]);
    assert_eq!(phone.call("POST", "/identity/connect/token", &[], &grant).status, 400, "not approved yet");

    let pending = laptop.get("/api/auth-requests/pending");
    assert_eq!(pending["data"][0]["publicKey"], "cGhvbmU=");
    let yes = json!({"deviceIdentifier": device_id(1), "key": "4.c2VhbGVk", "masterPasswordHash": null, "requestApproved": true});
    let done = laptop.call("PUT", &format!("/api/auth-requests/{id}"), yes.clone()).ok().json();
    assert_eq!(done["requestApproved"], true);
    assert_eq!(laptop.call("PUT", &format!("/api/auth-requests/{id}"), yes).status, 400, "answered twice");

    assert_eq!(phone.call("GET", &look, &[], b"").ok().json()["key"], "4.c2VhbGVk");
    let login = phone.call("POST", "/identity/connect/token", &[], &grant).ok().json();
    assert!(login["UserDecryptionOptions"]["WebAuthnPrfOption"].is_null());
    assert_eq!(phone.call("POST", "/identity/connect/token", &[], &grant).status, 400, "used twice");
    let mut phone = App::from(phone, login, 2);
    assert_eq!(phone.sync()["profile"]["email"], "a@example.org");
    assert_eq!(laptop.get("/api/devices")["data"].as_array().unwrap().len(), 2);
}

#[test]
fn android_finds_what_it_needs_to_open_the_vault() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut laptop = App::login(&s, &key, 1);
    let mut signs_in = |n: u32, kind: &str| {
        let mut http = Http::new(s.port);
        let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(n), "publicKey": "k", "accessCode": "c", "type": 0});
        let ask = http.call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok().json();
        let id = ask["id"].as_str().unwrap();
        laptop
            .call(
                "PUT",
                &format!("/api/auth-requests/{id}"),
                json!({"key": "4.c2VhbGVk", "requestApproved": true}),
            )
            .ok();
        let grant = form(&[
            ("grant_type", "password"),
            ("username", "a@example.org"),
            ("password", "c"),
            ("authRequest", id),
            ("deviceIdentifier", &device_id(n)),
            ("deviceType", kind),
        ]);
        let login = http.call("POST", "/identity/connect/token", &[], &grant).ok().json();
        let options = &login["UserDecryptionOptions"];
        (
            login["Key"].clone(),
            options["KeyConnectorOption"].is_object(),
            options["TrustedDeviceOption"].is_object(),
        )
    };
    assert_eq!(signs_in(2, "0"), (json!("4.c2VhbGVk"), true, false));
    assert_eq!(signs_in(3, "1"), (Value::Null, false, true));
}

#[test]
fn a_refused_request_is_gone() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut laptop = App::login(&s, &key, 1);
    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "x", "accessCode": "c"});
    let ask = laptop.http.call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok().json();
    let path = format!("/api/auth-requests/{}", ask["id"].as_str().unwrap());
    laptop
        .call("PUT", &path, json!({"deviceIdentifier": device_id(1), "key": "", "requestApproved": false}))
        .ok();
    assert_eq!(laptop.call("GET", &path, Value::Null).status, 404);
}

#[test]
fn items_change_only_from_their_latest_revision() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut a, mut b) = (App::login(&s, &key, 1), App::login(&s, &key, 2));
    let made = a.call("POST", "/api/ciphers", cipher("one")).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let seen = b.sync()["ciphers"][0].clone();
    assert_eq!(seen, made);

    let edit = |name: &str, from: &Value| {
        let mut c = cipher(name);
        c["lastKnownRevisionDate"] = from["revisionDate"].clone();
        c
    };
    let after = a.call("PUT", &path, edit("two", &made)).ok().json();
    let late = b.call("PUT", &path, edit("three", &seen));
    assert_eq!((late.status, late.message().contains("changed since you opened it")), (400, true));
    assert_eq!(envelope(&b.get(&path)), "two");
    assert!(after["revisionDate"].as_str() > made["revisionDate"].as_str());
    assert_eq!(after["creationDate"], made["creationDate"]);
    assert_eq!(b.call("PUT", &path, cipher("blind")).status, 400, "does not say what it edits");
}

/// Extension 2026.11.2 sends revision back without fraction. Good edit passes, stale one does not, however fast edits come.
#[test]
fn a_revision_cut_to_seconds_still_names_one_version() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut seen = app.call("POST", "/api/ciphers", cipher("0")).ok().json();
    let path = format!("/api/ciphers/{}", seen["id"].as_str().unwrap());
    for i in 1..5 {
        let mut edit = cipher(&i.to_string());
        edit["lastKnownRevisionDate"] = json!(format!("{}Z", &seen["revisionDate"].as_str().unwrap()[..19]));
        let next = app.call("PUT", &path, edit.clone()).ok().json();
        edit["data"] = blob("late");
        assert_eq!(app.call("PUT", &path, edit).status, 400, "stale within the same second");
        seen = next;
    }
}

#[test]
fn an_item_comes_back_as_it_was_sent() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut c = cipher("a");
    c["type"] = json!(99);
    c["newInAFutureRelease"] = json!({"n": [1.50, null]});
    let made = app.call("POST", "/api/ciphers", c.clone()).ok().json();
    for member in ["type", "reprompt", "key", "data", "newInAFutureRelease"] {
        assert_eq!(made[member], c[member]);
    }
    assert_eq!(made.get("notes"), None, "null is not kept");

    c["organizationId"] = json!("5f0c0c0c-0000-4000-8000-000000000000");
    assert_eq!(app.call("POST", "/api/ciphers", c).status, 400);
    // iPhone's sync would fail over it
    assert_eq!(app.call("POST", "/api/ciphers", json!({"data": blob("a")})).status, 400);
}

#[test]
fn folders_trash_and_bulk() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let folder = app.call("POST", "/api/folders", json!({"name": "2.f|o|l"})).ok().json();
    let mut c = cipher("a");
    c["folderId"] = folder["id"].clone();
    c["favorite"] = json!(true);
    let one = app.call("POST", "/api/ciphers", c).ok().json();
    let two = app
        .call("POST", "/api/ciphers/create", json!({"Cipher": cipher("b"), "CollectionIds": []}))
        .ok()
        .json();
    assert_eq!(
        (&one["folderId"], &one["favorite"], &two["folderId"]),
        (&folder["id"], &json!(true), &Value::Null)
    );
    let (p1, p2) = (
        format!("/api/ciphers/{}", one["id"].as_str().unwrap()),
        format!("/api/ciphers/{}", two["id"].as_str().unwrap()),
    );

    let both = json!({"ids": [one["id"], two["id"]]});
    app.call("PUT", "/api/ciphers/delete", both.clone()).ok();
    assert!(app.get(&p1)["deletedDate"].is_string() && app.get(&p2)["deletedDate"].is_string());
    let back = app.call("PUT", "/api/ciphers/restore", both.clone()).ok().json();
    assert_eq!(back["data"].as_array().unwrap().len(), 2);
    assert!(app.get(&p1)["deletedDate"].is_null());

    app.call("PUT", "/api/ciphers/move", json!({"ids": [two["id"]], "folderId": folder["id"]})).ok();
    assert_eq!(app.get(&p2)["folderId"], folder["id"]);
    app.call("PUT", &format!("{p2}/partial"), json!({"folderId": folder["id"], "favorite": true})).ok();
    app.call("PUT", &format!("{p1}/archive"), Value::Null).ok();
    let folder_path = format!("/api/folders/{}", folder["id"].as_str().unwrap());
    assert_eq!(app.call("PUT", &folder_path, json!({"name": "2.g|g|g"})).ok().json()["name"], "2.g|g|g");
    app.call("DELETE", &folder_path, Value::Null).ok();
    let sync = app.sync();
    assert_eq!(sync["folders"], json!([]));
    assert!(sync["ciphers"].as_array().unwrap().iter().all(|c| c["folderId"].is_null()));
    assert!(app.get(&p1)["archivedDate"].is_string());

    app.call("DELETE", &p1, Value::Null).ok();
    app.call("DELETE", "/api/ciphers", json!({"ids": [two["id"]]})).ok();
    assert_eq!(app.sync()["ciphers"], json!([]));
}

/// App moves its own copies then, and is told of no new revision: each keeps the one that next edit will name.
#[test]
fn items_can_be_edited_after_they_moved_or_lost_their_folder() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut folder = |name| app.call("POST", "/api/folders", json!({"name": name})).ok().json()["id"].clone();
    let (from, to) = (folder("2.f|r|o"), folder("2.t|o|o"));
    let mut item = cipher("a");
    item["folderId"] = from.clone();
    let made = app.call("POST", "/api/ciphers", item.clone()).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let folder_path = |id: &Value| format!("/api/folders/{}", id.as_str().unwrap());

    app.call("PUT", "/api/ciphers/move", json!({"ids": [made["id"]], "folderId": to})).ok();
    app.call("PUT", "/api/ciphers/move", json!({"ids": [made["id"]], "folderId": from})).ok();
    app.call("DELETE", &folder_path(&from), Value::Null).ok();
    let moved = app.get(&path);
    assert_eq!((&moved["folderId"], &moved["revisionDate"]), (&Value::Null, &made["revisionDate"]));

    // app that does not know yet still names it
    item["lastKnownRevisionDate"] = made["revisionDate"].clone();
    let edited = app.call("PUT", &path, item.clone()).ok().json();
    assert_eq!(edited["folderId"], Value::Null);
    assert!(edited["revisionDate"].as_str() > made["revisionDate"].as_str());
    assert_eq!(app.get(&path), edited);
    item["favorite"] = json!(true);
    let late = app.call("PUT", &path, item.clone());
    assert_eq!((late.status, &app.get(&path)), (400, &edited));

    // answer that names a new revision ends that: other devices take no news with the old one
    app.call("PUT", "/api/ciphers/move", json!({"ids": [made["id"]], "folderId": to})).ok();
    let mark = json!({"folderId": to, "favorite": true});
    let marked = app.call("PUT", &format!("{path}/partial"), mark).ok().json();
    assert!(marked["revisionDate"].as_str() > edited["revisionDate"].as_str());

    // app would show them in folder that it asked for
    let gone = app.call("PUT", "/api/ciphers/move", json!({"ids": [made["id"]], "folderId": from}));
    assert_eq!(gone.status, 404);
    assert_eq!(app.call("POST", "/api/ciphers", item).ok().json()["folderId"], Value::Null);
}

#[test]
fn many_items_change_though_another_device_deleted_one() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut item = |name: &str| app.call("POST", "/api/ciphers", cipher(name)).ok().json()["id"].clone();
    let [one, gone, two] = ["a", "b", "c"].map(&mut item);
    let path = |id: &Value| format!("/api/ciphers/{}", id.as_str().unwrap());
    app.call("DELETE", &path(&gone), Value::Null).ok();
    let mut socket = listen(&s, &app);
    assert_eq!(socket.hears(), b"{}\x1e");
    socket.heard();
    let ids = json!({"ids": [one, gone, two]});
    let mut other = App::login(&s, &key, 2);
    other.call("PUT", "/api/ciphers/delete", ids.clone()).ok();
    assert!(!socket.heard().is_empty());
    assert!(app.sync()["ciphers"].as_array().unwrap().iter().all(|c| c["deletedDate"].is_string()));
    let back = other.call("PUT", "/api/ciphers/restore", ids.clone()).ok().json();
    assert_eq!(back["data"].as_array().unwrap().len(), 2);
    other.call("DELETE", "/api/ciphers", ids).ok();
    assert_eq!(app.sync()["ciphers"], json!([]));
    // one alone: app must know
    assert_eq!(other.call("PUT", &format!("{}/delete", path(&gone)), Value::Null).status, 404);
}

/// Line drops between change and its answer: Chrome and Android then send request again, and tell nobody.
#[test]
fn a_request_that_comes_twice_is_done_once() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut app, mut other) = (App::login(&s, &key, 1), App::login(&s, &key, 2));
    let mut twice = |s: &mut Server, verb: &str, path: &str, body: Value| {
        let first = app.call(verb, path, body.clone()).ok();
        // nothing in memory of first one
        s.kill();
        s.boot();
        app.reconnect(s);
        let again = app.call(verb, path, body).ok();
        let [first, again] = [first, again].map(|a| if a.body.is_empty() { Value::Null } else { a.json() });
        // item has a file more: that is another version of it
        let of = |answer: &Value| answer.get("attachmentId").unwrap_or(answer).clone();
        assert_eq!(of(&first), of(&again), "{verb} {path}");
        first
    };
    let made = twice(&mut s, "POST", "/api/ciphers", cipher("a"));
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let mut edit = cipher("b");
    edit["lastKnownRevisionDate"] = made["revisionDate"].clone();
    let edited = twice(&mut s, "PUT", &path, edit.clone());
    let folder = twice(&mut s, "POST", "/api/folders", json!({"name": "2.f|x|y"}));
    // same words twice in one import are two items
    let import = json!({"ciphers": [cipher("c"), cipher("c")], "folders": [{"name": "2.g|x|y"}], "folderRelationships": []});
    twice(&mut s, "POST", "/api/ciphers/import", import);
    let about = json!({"key": "2.k|x|y", "fileName": "2.n|x|y", "fileSize": 5});
    let announced = twice(&mut s, "POST", &format!("{path}/attachment/v2"), about);
    other.reconnect(&s);
    let sync = other.sync();
    let count = |of: &str| sync[of].as_array().unwrap().len();
    assert_eq!((count("ciphers"), count("folders")), (3, 2));
    let now = sync["ciphers"].as_array().unwrap().iter().find(|c| c["id"] == made["id"]).unwrap();
    assert_eq!((&now["data"], now["attachments"].as_array().unwrap().len()), (&edited["data"], 1));

    // too late: another device went on from there
    let mut next = cipher("d");
    next["lastKnownRevisionDate"] = now["revisionDate"].clone();
    other.call("PUT", &path, next).ok();
    assert_eq!(app.call("PUT", &path, edit).status, 400);

    let file = format!("{path}/attachment/{}", announced["attachmentId"].as_str().unwrap());
    let folder = format!("/api/folders/{}", folder["id"].as_str().unwrap());
    for path in [file, folder, path] {
        app.call("DELETE", &path, Value::Null).ok();
        app.call("DELETE", &path, Value::Null).ok();
    }
    assert_eq!(app.sync()["ciphers"].as_array().unwrap().len(), 2);
}

/// App skips news of its own change. If it never heard that this one was saved, only refusal shows that its copy is old.
#[test]
fn an_app_with_an_old_copy_is_told_to_fetch_the_item() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut app, other) = (App::login(&s, &key, 1), App::login(&s, &key, 2));
    let made = app.call("POST", "/api/ciphers", cipher("a")).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let edit = |name: &str| {
        let mut edit = cipher(name);
        edit["lastKnownRevisionDate"] = made["revisionDate"].clone();
        edit
    };
    app.call("PUT", &path, edit("b")).ok();
    let mut sockets = [&app, &other].map(|app| listen(&s, app));
    for socket in &mut sockets {
        assert_eq!(socket.hears(), HELLO);
        socket.heard();
    }
    assert_eq!(app.call("PUT", &path, edit("c")).status, 400);
    let [mine, others] = sockets.map(|mut socket| socket.heard());
    let [news] = &mine[..] else { panic!("{mine:?}") };
    let says = |text: &str| news.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(says(made["id"].as_str().unwrap()));
    // app skips news with its own name on it
    assert!(!says(&device_id(1)));
    assert!(others.is_empty());
}

#[test]
fn text_is_kept_however_an_app_escapes_it() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    // iOS writes every slash so, and two of three encrypted names have one
    let mut call = |path: &str, body: String| {
        app.send("POST", path, &body.replace('/', r"\/"));
        app.http.read().unwrap().ok().json()
    };
    let folder = call("/api/folders", json!({"name": "2.a/b|c/d|e/f"}).to_string());
    assert_eq!(folder["name"], "2.a/b|c/d|e/f");
    let item = call("/api/ciphers", cipher("g/h").to_string());
    assert_eq!(item["data"], blob("g/h"));
    let about = json!({"key": "2.k/l|m|n", "fileName": "2.o/p|q|r", "fileSize": 5}).to_string();
    let told = call(&format!("/api/ciphers/{}/attachment/v2", item["id"].as_str().unwrap()), about);
    let file = &told["cipherResponse"]["attachments"][0];
    assert_eq!((&file["fileName"], &file["key"]), (&json!("2.o/p|q|r"), &json!("2.k/l|m|n")));
    assert_eq!(app.sync()["folders"][0], folder);
}

#[test]
fn an_export_code_is_the_one_the_page_shows() {
    let s = Server::start();
    let (key, other) = (join(&s, "a@example.org"), join(&s, "b@example.org"));
    let mut app = App::login(&s, &key, 1);
    app.call("POST", "/api/accounts/request-otp", Value::Null).ok();
    let code = app.get("/api/accounts/code")["code"].as_str().unwrap().to_owned();
    assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()), "{code}");
    app.call("POST", "/api/accounts/verify-otp", json!({"OTP": code})).ok();
    let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    assert_eq!(app.call("POST", "/api/accounts/verify-otp", json!({"OTP": wrong})).status, 400);
    let mut b = App::login(&s, &other, 2);
    assert_eq!(b.call("POST", "/api/accounts/verify-otp", json!({"OTP": code})).status, 400);
}

#[test]
fn an_app_is_told_what_to_leave_out() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let types = |device_type: &str, n: u32| -> Vec<Value> {
        let mut http = Http::new(s.port);
        let options = http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json();
        let body = String::from_utf8(login_body(&key, &options, &device_id(n), "2")).unwrap();
        let body = body.replace("deviceType=2&", &format!("deviceType={device_type}&"));
        let login = http.call("POST", "/identity/connect/token", &[], body.as_bytes()).ok().json();
        let sync = App::from(http, login, n).sync();
        let holders = sync["profile"]["organizationsNew"].as_array().unwrap();
        assert_eq!(sync["profile"]["organizations"], json!([]));
        let policies = sync["policiesNew"].as_array().unwrap();
        assert!(policies.iter().all(|p| p["organizationId"] == holders[0]["id"]));
        policies.iter().map(|p| p["type"].clone()).collect()
    };
    let mut app = App::login(&s, &key, 1);
    for (ask, has) in [("?excludeDomains=True", false), ("?excludeDomains=false", true), ("", true)] {
        assert_eq!(app.get(&format!("/api/sync{ask}"))["domains"].is_object(), has, "{ask}");
    }
    // Chrome, Firefox, desktop on Linux, Android
    assert_eq!(types("2", 1), [6, 14]);
    assert_eq!(types("3", 2), [6]);
    assert_eq!(types("8", 3), [6]);
    assert_eq!(types("0", 4), Vec::<Value>::new());
}

#[test]
fn what_is_left_out_says_so() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let refused = app.call("POST", "/api/sends", json!({"type": 0}));
    assert_eq!((refused.status, &*refused.message()), (400, "This server does not support Send."));
}

#[test]
fn icons_come_from_elsewhere_except_for_private_names() {
    let mut s = Server::start();
    let ask = |s: &Server, host: &str| {
        let a = Http::new(s.port).call("GET", &format!("/icons/{host}/icon.png"), &[], b"");
        let to = a.head.lines().find_map(|l| l.strip_prefix("location: ").map(str::to_owned));
        assert_eq!(
            (a.status, a.body.starts_with(b"<svg")),
            if to.is_some() { (302, false) } else { (200, true) }
        );
        to
    };
    let globe = None::<String>;
    assert_eq!(ask(&s, "GitHub.com").unwrap(), "https://icons.bitwarden.net/github.com/icon.png");
    assert_eq!(ask(&s, "router.lan"), globe);
    // same domain as vault
    assert_eq!(ask(&s, "nas.example.org"), globe);
    for (icons, answer) in [
        ("https://icons.example.net/", Some("https://icons.example.net/github.com/icon.png".to_owned())),
        ("off", globe),
    ] {
        s.kill();
        s.env = vec![("NUTHATCH_ICONS", icons.into())];
        s.boot();
        assert_eq!(ask(&s, "github.com"), answer);
    }
    s.kill();
    s.env = vec![("NUTHATCH_ICONS", "icons.example.net".into())];
    assert!(s.try_boot().unwrap_err().contains("NUTHATCH_ICONS must be a URL"));
}

#[test]
fn import_links_items_to_folders() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let ciphers: Vec<_> = (0..300).map(|i| cipher(&i.to_string())).collect();
    app.call("POST", "/api/ciphers/import", json!({
        "ciphers": ciphers, "folders": [{"name": "2.f|o|l"}], "folderRelationships": [{"key": 7, "value": 0}],
    }))
    .ok();
    let sync = app.sync();
    let all = sync["ciphers"].as_array().unwrap();
    assert_eq!(all.len(), 300);
    let inside: Vec<_> =
        all.iter().filter(|c| c["folderId"] == sync["folders"][0]["id"]).map(envelope).collect();
    assert_eq!(inside, ["7"]);

    // into a folder that is there, and beside it one that is gone
    let there = &sync["folders"][0]["id"];
    let folders = json!([{"id": there, "name": "2.f|o|l"}, {"id": device_id(9), "name": "2.n|e|w"}]);
    app.call(
        "POST",
        "/api/ciphers/import",
        json!({
            "ciphers": [cipher("x"), cipher("y")], "folders": folders,
            "folderRelationships": [{"key": 0, "value": 0}, {"key": 1, "value": 1}],
        }),
    )
    .ok();
    let sync = app.sync();
    let folders: Vec<_> =
        sync["folders"].as_array().unwrap().iter().map(|f| (&f["id"], &f["name"])).collect();
    assert_eq!(folders.len(), 2);
    let (new, _) = folders.iter().find(|(_, name)| **name == "2.n|e|w").unwrap();
    let place = |name: &str| {
        let all = sync["ciphers"].as_array().unwrap();
        all.iter().find(|c| envelope(c) == name).unwrap()["folderId"].clone()
    };
    assert_eq!((&place("x"), &place("y")), (there, *new));
}

#[test]
fn accounts_cannot_reach_each_other() {
    let mut s = Server::start();
    let (ka, kb) = (join(&s, "a@example.org"), join(&s, "b@example.org"));
    let (mut a, mut b) = (App::login(&s, &ka, 1), App::login(&s, &kb, 1));
    let made = a.call("POST", "/api/ciphers", cipher("a")).ok().json();
    let path = format!("/api/ciphers/{}", made["id"].as_str().unwrap());
    let mut edit = cipher("stolen");
    edit["lastKnownRevisionDate"] = made["revisionDate"].clone();
    assert_eq!(b.call("GET", &path, Value::Null).status, 404);
    assert_eq!(b.call("PUT", &path, edit).status, 404);
    // as for what was never there
    b.call("DELETE", &path, Value::Null).ok();
    assert_eq!(b.sync()["ciphers"], json!([]));
    assert_eq!(a.get(&path), made);

    let mut sockets = [listen(&s, &a), listen(&s, &b)];
    s.pass(4);
    for socket in &mut sockets {
        assert_eq!(socket.hears(), HELLO);
    }
    a.call("POST", "/api/ciphers", cipher("d")).ok();
    assert_eq!(sockets.map(|mut socket| socket.heard().len()), [1, 0]);
}

/// Standard says so, and what no app sends may not take memory.
#[test]
fn a_socket_ends_with_a_frame_no_app_sends() {
    let s = Server::start();
    let app = App::login(&s, &join(&s, "a@example.org"), 1);
    let masked = |first: u8, size: usize| {
        let mut frame = vec![first, 0x80 | 126];
        frame.extend((size as u16).to_be_bytes());
        frame.extend([0; 4]);
        frame.resize(frame.len() + size, b' ');
        frame
    };
    for (frame, goes_on) in [
        (masked(0x82, 4096), true),
        (masked(0x82, 4097), false),
        // not masked, and whole again if server took it for masked
        (vec![0x82, 1, 0, 0, 0, 0, 0], false),
        // first of several
        (vec![0x02, 0x81, 0, 0, 0, 0, 0], false),
        // length in eight bytes
        (vec![0x82, 0xff, 0, 0, 0, 0, 0, 0, 0, 1], false),
    ] {
        let mut socket = listen(&s, &app);
        socket.stream.write_all(&frame).unwrap();
        // ping
        let _ = socket.stream.write_all(b"\x89\x80\0\0\0\0");
        let pong = std::iter::from_fn(|| socket.frame()).any(|(kind, _)| kind == 10);
        assert_eq!(pong, goes_on, "{:x?}", &frame[..2]);
    }
    let mut socket = listen(&s, &app);
    socket.stream.write_all(&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8]).unwrap();
    assert_eq!(std::iter::from_fn(|| socket.frame()).last(), Some((8, vec![0x03, 0xe8])));
}

#[test]
fn only_the_account_page_changes_passkeys() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut page, mut app) = (App::page(&s, &key), App::login(&s, &key, 1));
    let first = page.get("/api/webauthn")["data"][0]["id"].as_str().unwrap().to_owned();
    let first = format!("/api/webauthn/{first}");
    assert_eq!(page.call("DELETE", &first, Value::Null).status, 400, "the only one");

    let options = page.call("POST", "/api/webauthn/options", Value::Null).ok().json()["options"].clone();
    assert_eq!(options["excludeCredentials"].as_array().unwrap().len(), 1);
    let spare = Passkey::new(key.user.clone());
    let new = new_passkey(&spare, &options);
    let mut elsewhere = new.clone();
    elsewhere["registration"] = spare.register_at(&options, EXTENSION);
    assert_eq!(page.call("POST", "/api/webauthn", elsewhere).status, 400, "made in the extension");
    assert_eq!(
        app.call("POST", "/api/webauthn", new.clone()).status,
        400,
        "a passkey opened this app just now"
    );
    let named = |page: &mut App, bytes| {
        let mut new = new.clone();
        new["name"] = json!("x".repeat(bytes));
        page.call("POST", "/api/webauthn", new)
    };
    assert_eq!(named(&mut page, 257).status, 400);
    named(&mut page, 256).ok();

    let mut other = App::login(&s, &spare, 2);
    assert_eq!(app.call("DELETE", &first, Value::Null).status, 400);
    page.call("DELETE", &first, Value::Null).ok();
    // sessions go on, passkey opens no more
    for open in [&mut page, &mut app, &mut other] {
        open.sync();
    }
    assert_eq!(app.renew(), Renewal::Renewed);
    let options = |http: &mut Http| {
        http.call("GET", "/identity/accounts/webauthn/assertion-options", &[], b"").ok().json()
    };
    for origin in [ORIGIN, EXTENSION] {
        let body = login_body_at(&key, &options(&mut app.http), &device_id(3), "2", origin);
        assert_eq!(app.http.call("POST", "/identity/connect/token", &[], &body).status, 400, "{origin}");
    }
}

#[test]
fn the_account_page_is_no_device() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let mut pages = [0; 3].map(|_| App::page(&s, &key));
    let about = &pages[0].login;
    assert_eq!(
        (&about["expires_in"], about["UserDecryptionOptions"]["WebAuthnPrfOption"].is_object()),
        (&json!(900), true)
    );
    for page in &mut pages {
        let devices = page.get("/api/devices")["data"].clone();
        assert_eq!((devices.as_array().unwrap().len(), &devices[0]["identifier"]), (1, &json!(device_id(1))));
        assert_eq!(page.sync()["profile"]["email"], "a@example.org");
    }
    // its token opens no socket, which would outlive it
    let hub = format!("/notifications/hub?access_token={}", pages[0].token);
    let upgrade = [("upgrade", "websocket"), ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")];
    assert_eq!(Http::new(s.port).call("GET", &hub, &upgrade, b"").status, 404);
    // page signs app out, not itself
    pages[1].call("DELETE", &format!("/api/devices/{}", device_id(1)), Value::Null).ok();
    assert_eq!(app.call("GET", "/api/sync", Value::Null).status, 503);
    pages[1].sync();
}

#[test]
fn a_device_signed_out_is_out_and_an_account_stays() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut a, mut b) = (App::login(&s, &key, 1), App::login(&s, &key, 2));
    let b_id = b.device.clone();
    a.call("POST", &format!("/api/devices/{b_id}/deactivate"), Value::Null).ok();
    assert_eq!(b.call("GET", "/api/sync", Value::Null).status, 503);
    // device that was away learns it when it renews its token, and only from this
    assert_eq!(b.renew(), Renewal::Ended);
    for session in [&mut a, &mut App::page(&s, &key)] {
        let refused = session.call("DELETE", "/api/accounts", Value::Null);
        assert_eq!(
            (refused.status, &*refused.message()),
            (400, "This server does not support deleting accounts.")
        );
        session.sync();
    }
}

#[test]
fn bad_tokens_and_large_bodies_are_refused() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let good = app.token.clone();
    // last part: server reads no other
    for i in [good.len() - 1, good.len() - 60, good.len() - 110] {
        let mut t = good.clone().into_bytes();
        t[i] = if t[i] == b'A' { b'B' } else { b'A' };
        app.token = String::from_utf8(t).unwrap();
        // last character has unused bits: may not decode, never passes as another token
        assert_eq!(app.call("GET", "/api/sync", Value::Null).status, 503, "{i}");
    }
    app.token = String::new();
    assert_eq!(app.call("GET", "/api/sync", Value::Null).status, 503);

    let mut http = Http::new(s.port);
    http.send("POST", "/api/ciphers/import", &[], &[]).unwrap();
    assert_eq!(http.read().unwrap().status, 503);
    use std::io::Write;
    http.stream.write_all(b"POST /api/ciphers/import HTTP/1.1\r\ncontent-length: 9000000\r\n\r\n").unwrap();
    assert_eq!(http.read().unwrap().status, 503, "refused before the body arrives");
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let s = Server::start();
    let mut http = Http::new(s.port);
    for _ in 0..20 {
        http.send("GET", "/api/config", &[], b"").unwrap();
        http.send("GET", "/api/nowhere", &[], b"").unwrap();
    }
    for _ in 0..20 {
        assert_eq!(http.read().unwrap().status, 200);
        assert_eq!(http.read().unwrap().status, 503);
    }
}

#[test]
fn a_large_vault_reaches_a_slow_reader() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut app = App::login(&s, &key, 1);
    let big = "x".repeat(4000);
    let ciphers: Vec<_> = (0..3000).map(|i| cipher(&format!("{i} {big}"))).collect();
    app.call(
        "POST",
        "/api/ciphers/import",
        json!({"ciphers": ciphers, "folders": [], "folderRelationships": []}),
    )
    .ok();
    let bearer = format!("Bearer {}", app.token);
    for _ in 0..3 {
        app.http.send("GET", "/api/sync", &[("authorization", &bearer)], b"").unwrap();
    }
    // answer has begun, server is not stuck on rest
    app.http.stream.peek(&mut [0]).unwrap();
    Http::new(s.port).call("GET", "/api/config", &[], b"").ok();
    for _ in 0..3 {
        let sync = app.http.read().unwrap().ok().json();
        assert_eq!(sync["ciphers"].as_array().unwrap().len(), 3000);
    }
}

/// It does nothing else while it waits: missed approval = waits forever.
#[test]
fn a_waiting_device_hears_of_its_approval_once_whenever_it_listens() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut laptop = App::login(&s, &key, 1);
    // nobody approves this one
    let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(3), "publicKey": "k", "accessCode": "c", "type": 0});
    let ask = Http::new(s.port).call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok();
    let mut waiting = connect(&s, &format!("anonymous-hub?Token={}", ask.json()["id"].as_str().unwrap()));
    greet(&mut waiting);
    assert_eq!(waiting.hears(), HELLO);
    let mut others = Vec::new();
    for approved in ["before it connects", "before it greets", "after it greets"] {
        let knock = json!({"email": "a@example.org", "deviceIdentifier": device_id(2), "publicKey": "k", "accessCode": "c", "type": 0});
        let ask =
            Http::new(s.port).call("POST", "/api/auth-requests", &[], knock.to_string().as_bytes()).ok();
        let id = ask.json()["id"].as_str().unwrap().to_owned();
        let mut approve = |now| {
            if now == approved {
                let yes = json!({"key": "4.c2VhbGVk", "requestApproved": true});
                laptop.call("PUT", &format!("/api/auth-requests/{id}"), yes).ok();
            }
        };
        approve("before it connects");
        let mut phone = connect(&s, &format!("anonymous-hub?Token={id}"));
        approve("before it greets");
        greet(&mut phone);
        assert_eq!(phone.hears(), HELLO);
        approve("after it greets");
        let heard = phone.heard();
        assert_eq!(heard.len(), 1, "approved {approved}");
        assert!(waiting.heard().is_empty());
        assert!(heard[0].windows(27).any(|w| w == b"AuthRequestResponseRecieved"));
        others.push(phone);
    }
    assert!(others.iter_mut().all(|other| other.heard().is_empty()));
}

#[test]
fn a_device_signed_out_is_told_and_only_that_one() {
    let mut s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut a, b, c) = (App::login(&s, &key, 1), App::login(&s, &key, 2), App::login(&s, &key, 3));
    let (mut to_b, mut to_c) = (listen(&s, &b), listen(&s, &c));
    // in turn that signs it out, server also closes sockets of devices signed out: news first
    s.jump(20);
    a.call("DELETE", &format!("/api/devices/{}", b.device), Value::Null).ok();
    a.call("POST", "/api/ciphers", cipher("a")).ok();
    assert_eq!((to_b.hears(), to_c.hears()), (HELLO.to_vec(), HELLO.to_vec()));
    // server hangs up after it told first one
    let topics = |all: Vec<Vec<u8>>| all.iter().map(|frame| topic(frame)).collect::<Vec<_>>();
    assert_eq!((topics(to_b.heard()), topics(to_c.heard())), (vec![SIGNED_OUT], vec![1]));
}

#[test]
fn a_change_is_pushed_with_its_revision() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let (mut a, mut b) = (App::login(&s, &key, 1), App::login(&s, &key, 2));
    let made = a.call("POST", "/api/ciphers", cipher("a")).ok().json();
    let id = made["id"].as_str().unwrap().to_owned();

    // device signs in: handshake waits until vault is open, though another one signs in too
    let start = std::time::Instant::now();
    b.sync();
    App::login(&s, &key, 3);
    let mut socket = listen(&s, &b);
    assert!(socket.heard().is_empty());
    assert_eq!(socket.hears(), HELLO);
    assert!(start.elapsed().as_millis() > 2900, "{:?}", start.elapsed());
    // later one does not
    b.sync();
    let mut socket = listen(&s, &b);
    assert_eq!(socket.heard(), [HELLO]);

    // edits this fast push revision ahead of clock
    for favorite in [true, false, true] {
        a.call("PUT", &format!("/api/ciphers/{id}/partial"), json!({"folderId": null, "favorite": favorite}))
            .ok();
        let revision = a.get(&format!("/api/ciphers/{id}"))["revisionDate"].as_str().unwrap().to_owned();
        let frame = socket.hears();
        let at = frame.windows(36).position(|w| w == id.as_bytes()).expect("names the item");
        // after "RevisionDate": d7 ff, nanoseconds, seconds
        let time = &frame[at + 36 + 13 + 2..][..8];
        let time = u64::from_be_bytes(time.try_into().unwrap());
        let seconds = revision[17..19].parse::<u64>().unwrap();
        assert_eq!((time >> 34) / 1_000_000, revision[20..23].parse::<u64>().unwrap());
        assert_eq!((time & 0x3_ffff_ffff) % 60, seconds);
    }
}

/// Name is in every token, and request with long head is refused.
#[test]
fn a_long_name_does_not_lock_the_account() {
    let s = Server::start();
    let key = join(&s, "a@example.org");
    let mut a = App::login(&s, &key, 1);
    let set = |a: &mut App, n| a.call("PUT", "/api/accounts/profile", json!({"name": "\u{1F511}".repeat(n)}));
    set(&mut a, 64).ok();
    assert_eq!(set(&mut a, 65).status, 400);
    let color = json!({"avatarColor": "x".repeat(257)});
    assert_eq!(a.call("PUT", "/api/accounts/avatar", color).status, 400);
    let mut a = App::login(&s, &key, 1);
    assert_eq!(a.sync()["profile"]["name"], "\u{1F511}".repeat(64));
}
