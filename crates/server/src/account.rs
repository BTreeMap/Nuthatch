use crate::api::{self, OLDEST_APP};
use crate::app::{Answer, App, Keys, NOT_FOUND, Profile, Refusal, SIGNED_OUT, UNKNOWN, UNREADABLE};
use crate::http;
use crate::hub::{Push, Topic};
use crate::json::Put;
use crate::phone::Phone;
use crate::text::{b64, parse_uuid, put_b64, unb64_exact, uuid_text};
use crate::vault;
use crate::webauthn::{Assertion, Registration};
use nuthatch_core::crypto::{hash, random};
use nuthatch_core::model::ANSWER_LIFE;
use nuthatch_core::state::{Ask, Asserted, Claims, Client, Device, Op, Passkey, Req, Resp, Session, User};
use nuthatch_core::token::{SEALED, access, challenge, invitation, open_invitation};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::borrow::Cow;

const FAILED: Refusal = Refusal(400, "This passkey was not accepted.");
/// ms, WebAuthn's default. Chrome keeps prompt open for 3 minutes at least.
const PROMPT: u64 = 300_000;
/// Bytes. Bitwarden's apps send 50 characters at most.
const MAX_NAME: usize = 256;
const LONG: Refusal = Refusal(400, "This is too long. The limit is 256 bytes.");
/// RSA key of 4096 bits has 736 characters
const MAX_KEY: usize = 4096;

/// `Device::info` in core.
#[derive(Serialize, Deserialize)]
struct DeviceInfo {
    name: String,
    r#type: u8,
    created: u64,
}

/// `Passkey::info` in core.
#[derive(Serialize, Deserialize)]
struct PasskeyInfo {
    id: String,
    name: String,
    created: u64,
}

/// `Passkey::wrapped` in core. First three are Bitwarden's: vault key under a key that only this passkey's PRF output opens.
/// `T`: text as sent, or JSON as stored, which goes out as it is.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Wrapped<T> {
    encrypted_user_key: T,
    encrypted_public_key: T,
    encrypted_private_key: T,
    /// page's own (`accountKey.ts`): this passkey opens it
    wrapped_account_key: T,
    /// account key opens it
    wrapped_passkey_key: T,
}

/// `Ask::info` in core.
#[derive(Serialize, Deserialize)]
struct AskInfo {
    /// of waiting device: approver seals vault key to it
    key: String,
    r#type: u8,
    created: u64,
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).expect("plain fields serialize")
}

fn info<'a, T: Deserialize<'a>>(b: &'a [u8]) -> T {
    serde_json::from_slice(b).expect("written by this server")
}

/// None: nobody can have it. PostgreSQL refuses some text, so it never sees these.
fn normal(email: &str) -> Option<String> {
    let email = email.trim().to_lowercase();
    let (name, place) = email.split_once('@')?;
    // Tokens and headers hold it. RFC 5321: 254 bytes; 64, @ and 255 taken apart.
    let plain = email.len() <= 320 && !email.contains(|c: char| c.is_whitespace() || c.is_control());
    (plain && !name.is_empty() && !place.is_empty()).then_some(email)
}

fn owner(app: &App, email: &str) -> Answer<Option<u128>> {
    normal(email).map_or(Ok(None), |email| app.owner(&email))
}

/// What invitation signs of address.
fn digest(email: &str) -> u128 {
    u128::from_be_bytes(*hash(email.as_bytes()).first_chunk().expect("a hash is longer"))
}

/// Not stored: used invitation = account exists.
pub fn invite(origin: &str, keys: &Keys, email: &str, until: u64) -> Option<String> {
    let email = normal(email)?;
    let sealed = invitation(&keys.invitation, App::id(), digest(&email), until);
    Some(format!("{origin}/#invite={}&email={}", b64(&sealed), utf8_percent_encode(&email, NON_ALPHANUMERIC)))
}

const UNINVITED: Refusal = Refusal(400, "This invitation is invalid or has expired.");
const USED: Refusal = Refusal(400, "This account already exists.");

/// (account id, end)
fn invited(app: &App, invite: &str, email: &str) -> Answer<(u128, u64)> {
    let (uid, signed, until) = unb64_exact::<SEALED>(invite.as_bytes())
        .and_then(|sealed| open_invitation(&app.keys.invitation, &sealed))
        .ok_or(UNINVITED)?;
    if signed != digest(email) || app.now >= until {
        return Err(UNINVITED);
    }
    match app.owner_but(uid, email)? {
        Some(owner) => {
            app.concerns(owner);
            Err(USED)
        }
        None => Ok((uid, until)),
    }
}

/// Signed time, not stored. `who` is zero for sign-in.
fn fresh_challenge(app: &App, who: u128) -> String {
    b64(&challenge(&app.keys.challenge, App::id(), who, app.now))
}

pub fn assertion_options(app: &App, version: &[u8], out: &mut Vec<u8>) -> Answer {
    // extension shows this in words, but refusal of its passkey as "Passkey authentication failed". Page sends none
    if !version.is_empty() && is_too_old(version) {
        return Err(TOO_OLD);
    }
    let challenge = fresh_challenge(app, 0);
    out.raw(r#"{"object":"webAuthnLoginAssertionOptions","options":{"allowCredentials":[],"extensions":null,"challenge":"#);
    out.text(&challenge).raw(r#","rpId":"#).text(&app.site.rp_id);
    out.raw(r#","timeout":"#)
        .number(PROMPT)
        .raw(r#","userVerification":"required"},"token":"#)
        .text(&challenge);
    out.raw("}");
    Ok(())
}

fn creation_options(app: &App, uid: u128, email: &str, have: &[String], out: &mut Vec<u8>) {
    out.raw(r#"{"options":{"challenge":"#).text(&fresh_challenge(app, uid));
    out.raw(r#","rp":{"name":"Nuthatch","id":"#).text(&app.site.rp_id);
    out.raw(r#"},"user":{"id":"#).text(&b64(&uid.to_be_bytes()));
    out.raw(r#","name":"#).text(email).raw(r#","displayName":"#).text(email);
    out.raw(r#"},"pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8},{"type":"public-key","alg":-257}],"#);
    out.raw(r#""authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"#);
    out.raw(r#""attestation":"none","timeout":"#).number(PROMPT).raw(r#","excludeCredentials":"#);
    out.list(have, |out, id| {
        out.raw(r#"{"type":"public-key","id":"#).text(id).raw("}");
    });
    out.raw("}}");
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewPasskey {
    registration: Registration,
    name: String,
    #[serde(flatten)]
    wrapped: Wrapped<String>,
}

fn new_passkey(app: &App, new: &NewPasskey, who: u128) -> Answer<(u128, Passkey)> {
    let (made, issued) = new.registration.read(&app.site, &app.keys.challenge, who).ok_or(FAILED)?;
    if app.now > issued + ANSWER_LIFE {
        return Err(FAILED);
    }
    let name = new.name.trim();
    if name.len() > MAX_NAME {
        return Err(LONG);
    }
    let passkey = Passkey {
        used: 0,
        public: made.public,
        info: bytes(&PasskeyInfo { id: b64(&made.id), name: name.to_owned(), created: app.now }),
        wrapped: bytes(&new.wrapped),
    };
    Ok((made.cred, passkey))
}

pub fn passkeys(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
    out.list(app.user(c)?.passkeys.pairs(), |out, (cred, p)| {
        let (i, w): (PasskeyInfo, Wrapped<String>) = (info(&p.info), info(&p.wrapped));
        out.raw(r#"{"object":"webauthnCredential","prfStatus":0,"id":"#)
            .id(cred)
            .raw(r#","name":"#)
            .text(&i.name);
        out.raw(r#","creationDate":"#).date(i.created).raw(r#","credentialId":"#).text(&i.id);
        out.raw(r#","wrappedPasskeyKey":"#).text(&w.wrapped_passkey_key).raw("}");
    });
    out.raw("}");
    Ok(())
}

pub fn add_passkey_options(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    let u = app.user(c)?;
    let have: Vec<_> = u.passkeys.pairs().iter().map(|(_, p)| info::<PasskeyInfo>(&p.info).id).collect();
    creation_options(app, c.uid, &Profile::of(u).email, &have, out);
    Ok(())
}

pub fn add_passkey(app: &mut App, c: &Claims, body: &[u8]) -> Answer {
    let (cred, passkey) = new_passkey(app, &serde_json::from_slice(body).map_err(|_| UNREADABLE)?, c.uid)?;
    app.act(c, Op::AddPasskey { cred, passkey })?;
    app.announce(Push::account(c.uid, Topic::Vault, 0, app.now));
    Ok(())
}

pub fn drop_passkey(app: &mut App, c: &Claims, cred: u128) -> Answer {
    if app.user(c)?.passkeys.len() == 1 {
        return Err(Refusal(400, "Add another passkey first."));
    }
    app.act(c, Op::RemovePasskey { cred })?;
    app.announce(Push::account(c.uid, Topic::Vault, 0, app.now));
    Ok(())
}

#[derive(Deserialize)]
struct JoinOptions<'a> {
    #[serde(borrow)]
    invite: Cow<'a, str>,
    #[serde(borrow)]
    email: Cow<'a, str>,
}

pub fn join_options(app: &App, body: &[u8], out: &mut Vec<u8>) -> Answer {
    let ask: JoinOptions = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let (uid, _) = invited(app, &ask.invite, &ask.email)?;
    creation_options(app, uid, &ask.email, &[], out);
    // page binds account's keys to its id
    out.truncate(out.len() - 1);
    out.raw(r#","userId":"#).id(uid).raw("}");
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Join<'a> {
    #[serde(borrow)]
    invite: Cow<'a, str>,
    #[serde(borrow)]
    email: Cow<'a, str>,
    passkey: NewPasskey,
    #[serde(borrow)]
    keys: &'a RawValue,
}

pub fn join(app: &mut App, body: &[u8]) -> Answer {
    let join: Join = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let (uid, until) = invited(app, &join.invite, &join.email)?;
    let email = join.email.into_owned();
    Keyring::read(join.keys.get().as_bytes()).ok_or(UNREADABLE)?;
    let (cred, passkey) = new_passkey(app, &join.passkey, uid)?;
    let profile = Profile { email, name: None, color: None, created: app.now }.bytes();
    let keys = join.keys.get().as_bytes().to_vec();
    match app.serve(Req::Join { uid, until, profile, keys, cred, passkey })? {
        Resp::Done => {
            app.index(uid);
            Ok(())
        }
        _ => Err(USED),
    }
}

/// `User::keys` in core, as page sent it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Keyring<'a> {
    /// name of vault key: app tells old one by it
    #[serde(borrow)]
    user_key_id: Cow<'a, str>,
    /// all wrapped by vault key, returned as sent
    #[serde(borrow)]
    account_keys: &'a RawValue,
}

impl<'a> Keyring<'a> {
    fn read(b: &'a [u8]) -> Option<Self> {
        let keyring: Self = serde_json::from_slice(b).ok()?;
        serde_json::from_str::<AccountKeys>(keyring.account_keys.get()).ok()?;
        Some(keyring)
    }

    fn of(u: &'a User) -> Self {
        serde_json::from_slice(&u.keys).expect("checked when stored")
    }

    /// older response fields repeat it
    fn pair(&self) -> KeyPair<'a> {
        let keys: AccountKeys = serde_json::from_str(self.account_keys.get()).expect("checked when stored");
        keys.public_key_encryption_key_pair
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountKeys<'a> {
    #[serde(borrow)]
    public_key_encryption_key_pair: KeyPair<'a>,
    /// version 2 accounts only
    #[serde(borrow)]
    #[expect(dead_code, reason = "must be present")]
    signature_key_pair: &'a RawValue,
    #[serde(borrow)]
    #[expect(dead_code, reason = "must be present")]
    security_state: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyPair<'a> {
    #[serde(borrow)]
    wrapped_private_key: Cow<'a, str>,
    #[serde(borrow)]
    public_key: Cow<'a, str>,
}

#[derive(Default)]
struct Grant<'a> {
    kind: Cow<'a, str>,
    refresh: Cow<'a, str>,
    username: Cow<'a, str>,
    /// access code of request to join; no password exists
    code: Cow<'a, str>,
    request: Cow<'a, str>,
    response: Cow<'a, str>,
    device: Cow<'a, str>,
    device_name: Cow<'a, str>,
    device_type: Cow<'a, str>,
    client: Cow<'a, str>,
}

impl<'a> Grant<'a> {
    fn read(body: &'a [u8]) -> Self {
        let mut g = Grant::default();
        for (name, value) in form_urlencoded::parse(body) {
            // apps differ in case and underscores
            let name: String =
                name.chars().filter(|c| *c != '_').map(|c| c.to_ascii_lowercase()).take(24).collect();
            match name.as_str() {
                "granttype" => g.kind = value,
                "refreshtoken" => g.refresh = value,
                "username" => g.username = value,
                "password" => g.code = value,
                "authrequest" => g.request = value,
                "deviceresponse" => g.response = value,
                "deviceidentifier" => g.device = value,
                "devicename" => g.device_name = value,
                "devicetype" => g.device_type = value,
                "clientid" => g.client = value,
                _ => {}
            }
        }
        g
    }
}

/// Account, device, secret.
const REFRESH: usize = 16 + 16 + 32;

pub fn token(app: &mut App, version: &[u8], body: &[u8], re: &mut http::Reply) -> Answer {
    let g = Grant::read(body);
    if g.kind == "refresh_token" {
        renew(app, &g, re)
    } else {
        api::json(re, |out| sign_in(app, version, &g, out))
    }
}

fn renew(app: &mut App, g: &Grant, re: &mut http::Reply) -> Answer {
    let b = unb64_exact::<REFRESH>(g.refresh.as_bytes()).ok_or(UNKNOWN)?;
    let id = |at: usize| u128::from_be_bytes(b[at..at + 16].try_into().expect("sixteen bytes"));
    match app.serve(Req::Refresh { uid: id(0), dev: id(16), secret: hash(&b[32..]) })? {
        Resp::Token(c) => re.json(|out| {
            out.raw(r#"{"access_token":""#);
            put_token(app, &c, &g.client, out);
            out.raw(r#"","expires_in":"#).number((c.exp - app.now) / 1000);
            out.raw(r#","token_type":"Bearer","scope":"api offline_access","refresh_token":"#)
                .text(&g.refresh);
            out.raw("}");
        }),
        Resp::Ended => re.ended(SIGNED_OUT.1),
        _ => return Err(UNKNOWN),
    }
    Ok(())
}

/// App that signs in again without signing out is same device: relay knows a phone by this time.
fn new_since(app: &App, uid: u128, dev: u128) -> u64 {
    let device = app.peek(uid).and_then(|u| signed_in(u, dev));
    device.map_or(app.now, |device| info::<DeviceInfo>(&device.info).created)
}

const TOO_OLD: Refusal =
    Refusal(400, "This app is too old for this server. Update the app, then log in again.");

/// `2026.11.2`: all that apps say about what they can do. No number = too old.
fn is_too_old(version: &[u8]) -> bool {
    let parts = version.split(|b| *b == b'.').map(|n| std::str::from_utf8(n).ok()?.parse::<u16>().ok());
    parts.lt(OLDEST_APP.map(Some))
}

fn sign_in(app: &mut App, version: &[u8], g: &Grant, out: &mut Vec<u8>) -> Answer {
    // page comes with server
    if g.client != "web" && is_too_old(version) {
        return Err(TOO_OLD);
    }
    let secret: [u8; 32] = random();
    let device = |uid, dev| Device {
        secret: hash(&secret),
        info: bytes(&DeviceInfo {
            name: g.device_name.chars().take(64).collect(),
            r#type: g.device_type.parse().unwrap_or(0),
            created: new_since(app, uid, dev),
        }),
    };
    let mut approved = None;
    let (request, cred) = match &*g.kind {
        "webauthn" => {
            let sent: Assertion = serde_json::from_str(&g.response).map_err(|_| UNREADABLE)?;
            let seen = sent.read(&app.site, &app.keys.challenge).ok_or(FAILED)?;
            let public = app.here(seen.uid)?.passkey(seen.uid, seen.cred).ok_or(FAILED)?.public.clone();
            if !seen.signed_by(&public) {
                return Err(FAILED);
            }
            // page is no device
            let dev = if seen.page { 0 } else { parse_uuid(&g.device).ok_or(UNREADABLE)? };
            let by =
                Asserted { uid: seen.uid, cred: seen.cred, public, issued: seen.issued, page: seen.page };
            (Req::Login { by, dev, device: device(seen.uid, dev) }, Some(seen.cred))
        }
        // approval by other device comes as password sign-in
        "password" if !g.request.is_empty() => {
            let uid = owner(app, &g.username)?.ok_or(NOT_APPROVED)?;
            let rq = parse_uuid(&g.request).ok_or(UNREADABLE)?;
            let code = hash(g.code.as_bytes());
            let ask = app.here(uid)?.ask(uid, rq, &code);
            approved = ask.and_then(|ask| ask.key.clone());
            (Req::Enter { uid, rq, code, device: device(uid, ask.map_or(0, |ask| ask.dev)) }, None)
        }
        "password" => {
            return Err(Refusal(
                400,
                "This server does not use passwords. Log in with a passkey or with another device.",
            ));
        }
        _ => return Err(Refusal(400, "This server does not support this sign-in method.")),
    };
    let Resp::Token(c) = app.serve(request)? else {
        return Err(if cred.is_some() { FAILED } else { NOT_APPROVED });
    };

    let u = app.user(&c)?;
    let keys = Keyring::of(u);
    out.raw(r#"{"access_token":""#);
    put_token(app, &c, &g.client, out);
    if let Client::App { dev } = c.client {
        out.raw(r#"","refresh_token":""#);
        put_b64(out, &[&c.uid.to_be_bytes()[..], &dev.to_be_bytes(), &secret].concat());
    }
    out.raw(r#"","expires_in":"#).number((c.exp - app.now) / 1000);
    out.raw(r#","token_type":"Bearer","scope":"api offline_access","unofficialServer":true"#);
    // apps insist on these even without password
    out.raw(r#","Kdf":0,"KdfIterations":600000,"KdfMemory":null,"KdfParallelism":null"#);
    out.raw(r#","ForcePasswordReset":false,"ResetMasterPassword":false,"MasterPasswordPolicy":null"#);
    // Android opens vault with approved key only when it finds one here too
    let android = g.device_type == "0";
    if let Some(key) = approved.filter(|_| android) {
        out.raw(r#","Key":"#).text(&String::from_utf8_lossy(&key));
    }
    out.raw(r#","PrivateKey":"#).text(&keys.pair().wrapped_private_key);
    out.raw(r#","AccountKeys":"#).raw(keys.account_keys.get());
    out.raw(r#","UserDecryptionOptions":{"Object":"userDecryptionOptions","HasMasterPassword":false,"UserKeyId":"#);
    out.text(&keys.user_key_id);
    // Without one of these apps ask user to choose a password. Android with the first asks for approval after every lock.
    out.raw(if android {
        r#","KeyConnectorOption":{"KeyConnectorUrl":""}"#
    } else {
        r#","TrustedDeviceOption":{"HasAdminApproval":false,"HasLoginApprovingDevice":true,"HasManageResetPasswordPermission":false,"IsTdeOffboarding":false,"EncryptedPrivateKey":null,"EncryptedUserKey":null}"#
    });
    if let Some(p) = cred.and_then(|cred| u.passkeys.get(cred)) {
        let (i, w): (PasskeyInfo, Wrapped<&RawValue>) = (info(&p.info), info(&p.wrapped));
        out.raw(r#","WebAuthnPrfOption":{"EncryptedPrivateKey":"#).raw(w.encrypted_private_key.get());
        out.raw(r#","EncryptedUserKey":"#).raw(w.encrypted_user_key.get());
        out.raw(r#","CredentialId":"#).text(&i.id).raw(r#","Transports":[]"#);
        if c.device().is_none() {
            out.raw(r#","WrappedAccountKey":"#).raw(w.wrapped_account_key.get());
        }
        out.raw("}");
    }
    out.raw("}}");
    if let Client::App { dev } = c.client {
        app.signed_in(dev);
    }
    Ok(())
}

const NO_ACCOUNT: Refusal = Refusal(404, "There is no account with this email address.");

const NOT_APPROVED: Refusal =
    Refusal(400, "This sign-in request was not approved. Start again and approve it on another device.");

/// Apps read first two parts, server only third.
fn put_token(app: &App, c: &Claims, client: &str, out: &mut Vec<u8>) {
    #[derive(Serialize)]
    struct Said<'a> {
        nbf: u64,
        exp: u64,
        iss: &'a str,
        client_id: &'a str,
        sub: String,
        name: &'a str,
        email: &'a str,
        email_verified: bool,
        premium: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        scope: [&'a str; 2],
        amr: [&'a str; 1],
    }
    let Ok(u) = app.user(c) else { return };
    let p = Profile::of(u);
    let said = Said {
        nbf: app.now / 1000,
        exp: c.exp / 1000,
        iss: &app.site.origin,
        client_id: client,
        sub: uuid_text(c.uid),
        name: p.name.as_deref().unwrap_or(&p.email),
        email: &p.email,
        email_verified: true,
        premium: true,
        device: c.device().map(uuid_text),
        scope: ["api", "offline_access"],
        amr: ["Application"],
    };
    put_b64(out, br#"{"alg":"BLAKE3","typ":"JWT"}"#);
    out.push(b'.');
    put_b64(out, &bytes(&said));
    out.push(b'.');
    put_b64(out, &access(&app.keys.access, c));
}

/// Extension obeys policies of accepted organization and shows it nowhere until confirmed.
/// No other way to hide what server lacks.
const POLICY_HOLDER: &str = r#"{"object":"profileOrganization","id":"00000000-0000-4000-8000-000000000000","name":"Nuthatch","status":1,"type":2,"enabled":true,"usePolicies":true,"productTierType":0,"permissions":{}}"#;

/// Policies, by apps' numbers.
const NO_SEND: u8 = 6;
const NO_PIN: u8 = 14;

fn policies(kind: u8) -> &'static [u8] {
    match kind {
        // Chromium signs in with passkey: PIN would be weaker key to same vault
        2 | 4 | 5 | 19 => &[NO_SEND, NO_PIN],
        // others need approval for each sign-in, PIN spares it
        3 | 20 | 6..=8 => &[NO_SEND],
        _ => &[],
    }
}

fn put_policy(out: &mut Vec<u8>, policy: u8) {
    out.raw(r#"{"object":"policy","id":"#).id(policy.into());
    out.raw(r#","organizationId":"00000000-0000-4000-8000-000000000000","type":"#).number(policy.into());
    out.raw(r#","data":null,"enabled":true,"canToggleState":false,"revisionDate":"2026-01-01T00:00:00Z"}"#);
}

/// By apps' numbers.
fn kind(u: &User, c: &Claims) -> u8 {
    c.device().and_then(|dev| signed_in(u, dev)).map_or(14, |d| info::<DeviceInfo>(&d.info).r#type)
}

fn put_profile(u: &User, c: &Claims, out: &mut Vec<u8>) {
    let (p, keys) = (Profile::of(u), Keyring::of(u));
    out.raw(r#"{"object":"profile","id":"#).id(c.uid);
    out.raw(r#","name":"#).maybe_text(p.name.as_deref()).raw(r#","email":"#).text(&p.email);
    out.raw(r#","emailVerified":true,"premium":true,"premiumFromOrganization":false,"culture":"en-US","twoFactorEnabled":false,"key":null"#);
    out.raw(r#","privateKey":"#).text(&keys.pair().wrapped_private_key);
    out.raw(r#","accountKeys":"#).raw(keys.account_keys.get());
    // apps sign out when it changes, and so does server
    out.raw(r#","securityStamp":"#).id(u128::from(u.epoch) + 1);
    // younger than 30 days: apps show setup tips, ask for profile at every start
    out.raw(r#","avatarColor":"#)
        .maybe_text(p.color.as_deref())
        .raw(r#","creationDate":"2000-01-01T00:00:00Z""#);
    out.raw(
        r#","forcePasswordReset":false,"usesKeyConnector":false,"providers":[],"providerOrganizations":[]"#,
    );
    let holder = if policies(kind(u, c)).is_empty() { "" } else { POLICY_HOLDER };
    out.raw(r#","organizations":[],"organizationsNew":["#).raw(holder).raw("]}");
}

pub fn profile(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    put_profile(app.user(c)?, c, out);
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileSent {
    name: Option<String>,
    avatar_color: Option<String>,
}

/// Apps set avatar and name by separate requests.
pub fn set_profile(app: &mut App, c: &Claims, body: &[u8], avatar: bool, out: &mut Vec<u8>) -> Answer {
    let sent: ProfileSent = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let mut p = Profile::of(app.user(c)?);
    // name is in every token, and request with long token is refused
    if [&sent.name, &sent.avatar_color].into_iter().flatten().any(|text| text.len() > MAX_NAME) {
        return Err(LONG);
    }
    if avatar {
        p.color = sent.avatar_color
    } else {
        p.name = sent.name.filter(|n| !n.is_empty())
    }
    let rev = app.act(c, Op::Profile { profile: p.bytes() })?;
    app.announce(Push::vault(c, Topic::Vault, 0, rev));
    profile(app, c, out)
}

pub fn keys(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    let u = app.user(c)?;
    let keys = Keyring::of(u);
    let pair = keys.pair();
    out.raw(r#"{"object":"keys","key":null,"privateKey":"#).text(&pair.wrapped_private_key);
    out.raw(r#","publicKey":"#).text(&pair.public_key).raw(r#","accountKeys":"#).raw(keys.account_keys.get());
    out.raw("}");
    Ok(())
}

pub fn sync(app: &mut App, c: &Claims, domains: bool, out: &mut Vec<u8>) -> Answer {
    vault::tidy(app, c)?;
    if let Client::App { dev } = c.client {
        app.synced(dev);
    }
    let u = app.user(c)?;
    out.raw(r#"{"object":"sync","profile":"#);
    put_profile(u, c, out);
    out.push(b',');
    vault::put_all(u, out);
    out.raw(r#","collections":[],"policies":[],"sends":[],"policiesNew":"#);
    out.list(policies(kind(u, c)), |out, policy| put_policy(out, *policy));
    out.raw(if domains { r#","domains":"# } else { r#","domains":null"# });
    if domains {
        out.raw(DOMAINS);
    }
    out.raw(r#","userDecryption":{"object":"userDecryption","masterPasswordUnlock":null,"userKeyId":"#);
    out.text(&Keyring::of(u).user_key_id).raw(r#","webAuthnPrfOptions":"#);
    out.list(u.passkeys.pairs(), |out, (_, p)| {
        let (i, w): (PasskeyInfo, Wrapped<&RawValue>) = (info(&p.info), info(&p.wrapped));
        out.raw(r#"{"encryptedPrivateKey":"#).raw(w.encrypted_private_key.get());
        out.raw(r#","encryptedUserKey":"#).raw(w.encrypted_user_key.get());
        out.raw(r#","credentialId":"#).text(&i.id).raw(r#","transports":[]}"#);
    });
    out.raw("}}");
    Ok(())
}

/// ms a code is shown. Works for as long again.
const CODE_LIFE: u64 = 300_000;

/// App asks for it before export and believes it was emailed. Account page shows it.
/// Only app acts on it: opens nothing on server.
fn code(app: &App, uid: u128, turn: u64) -> String {
    let tag = app.keys.code.tag(&[&uid.to_be_bytes()[..], &turn.to_be_bytes()].concat());
    let n = u64::from_be_bytes(*tag.first_chunk().expect("tags are longer"));
    format!("{:06}", n % 1_000_000)
}

pub fn show_code(app: &App, c: &Claims, out: &mut Vec<u8>) {
    out.raw(r#"{"code":"#).text(&code(app, c.uid, app.now / CODE_LIFE)).raw("}");
}

#[derive(Deserialize)]
struct Code<'a> {
    #[serde(borrow, rename = "OTP", alias = "otp")]
    code: Cow<'a, str>,
}

pub fn check_code(app: &App, c: &Claims, body: &[u8]) -> Answer {
    let sent: Code = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let turn = app.now / CODE_LIFE;
    if [turn, turn - 1].iter().any(|turn| code(app, c.uid, *turn) == sent.code.trim()) {
        return Ok(());
    }
    Err(Refusal(400, "This code is not valid. The current one is on the account page."))
}

fn signed_in(u: &User, dev: u128) -> Option<&Device> {
    u.devices.get(dev).and_then(Session::device)
}

fn all_signed_in(u: &User) -> impl Iterator<Item = (u128, &Device)> {
    u.devices.pairs().into_iter().filter_map(|(dev, session)| Some((dev, session.device()?)))
}

pub const DOMAINS: &str = r#"{"object":"domains","equivalentDomains":[],"globalEquivalentDomains":[]}"#;

fn put_device(dev: u128, d: &Device, asks: &[(u128, &Ask)], out: &mut Vec<u8>) {
    let i: DeviceInfo = info(&d.info);
    out.raw(r#"{"object":"device","id":"#).id(dev).raw(r#","identifier":"#).id(dev);
    out.raw(r#","name":"#).text(&i.name).raw(r#","type":"#).number(i.r#type.into());
    out.raw(r#","typeName":"#).text(device_type(i.r#type));
    out.raw(r#","creationDate":"#).date(i.created).raw(r#","lastActivityDate":null,"isTrusted":false"#);
    out.raw(r#","encryptedUserKey":null,"encryptedPublicKey":null,"devicePendingAuthRequest":"#);
    let waiting = asks.iter().filter(|(_, a)| a.dev == dev && a.key.is_none());
    match waiting.max_by_key(|(_, a)| a.until) {
        Some((rq, a)) => {
            out.raw(r#"{"id":"#)
                .id(*rq)
                .raw(r#","creationDate":"#)
                .date(info::<AskInfo>(&a.info).created)
                .raw("}");
        }
        None => {
            out.raw("null");
        }
    }
    out.raw("}");
}

pub fn devices(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    let u = app.user(c)?;
    let asks = u.asks.pairs();
    out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
    out.list(all_signed_in(u), |out, (dev, d)| put_device(dev, d, &asks, out)).raw("}");
    Ok(())
}

pub fn device(app: &App, c: &Claims, dev: u128, out: &mut Vec<u8>) -> Answer {
    let u = app.user(c)?;
    put_device(dev, signed_in(u, dev).ok_or(NOT_FOUND)?, &u.asks.pairs(), out);
    Ok(())
}

/// By apps' numbers.
fn is_phone(d: &Device) -> bool {
    info::<DeviceInfo>(&d.info).r#type <= 1
}

/// Once everything is signed out there is no telling.
pub fn concerns_phones(app: &App, push: &Push) -> bool {
    // waiting apps ask for it themselves, and relay cannot reach one device alone
    if push.guest || push.only.is_some() {
        return false;
    }
    let mut devices = app.peek(push.uid).into_iter().flat_map(all_signed_in);
    devices.any(|(dev, d)| Some(dev) != push.by && is_phone(d))
}

/// If it is one, and signed in.
fn phone(u: &User, uid: u128, dev: u128) -> Option<Phone> {
    let device = signed_in(u, dev).filter(|d| is_phone(d))?;
    let DeviceInfo { r#type: kind, created: since, .. } = info(&device.info);
    Some(Phone { uid, dev, kind, since })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Address {
    push_token: String,
}

/// Refused app asks again at next start, so push works soon after it is turned on.
pub fn set_address(app: &App, c: &Claims, body: &[u8]) -> Answer {
    let sent: Address = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let dev = c.device().ok_or(NOT_FOUND)?;
    let phone = phone(app.user(c)?, c.uid, dev).ok_or(NOT_FOUND)?;
    app.phones.as_ref().ok_or(NOT_FOUND)?.register(phone, sent.push_token);
    Ok(())
}

pub fn clear_address(app: &App, c: &Claims) -> Answer {
    let (Some(phones), Some(dev)) = (&app.phones, c.device()) else { return Ok(()) };
    if let Some(phone) = app.here(c.uid)?.user(c.uid).and_then(|u| phone(u, c.uid, dev)) {
        phones.forget(phone);
    }
    Ok(())
}

pub fn drop_device(app: &mut App, c: &Claims, dev: u128) -> Answer {
    let phone = phone(app.user(c)?, c.uid, dev);
    app.act(c, Op::DropDevice { dev })?;
    if let (Some(phones), Some(phone)) = (&app.phones, phone) {
        phones.forget(phone);
    }
    app.announce(Push::device(c.uid, dev, Topic::SignedOut, app.now));
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Knock {
    email: String,
    device_identifier: String,
    public_key: String,
    access_code: String,
}

fn put_ask(app: &App, rq: u128, a: &Ask, out: &mut Vec<u8>) {
    let i: AskInfo = info(&a.info);
    out.raw(r#"{"object":"auth-request","id":"#).id(rq).raw(r#","publicKey":"#).text(&i.key);
    out.raw(r#","requestDeviceIdentifier":"#)
        .id(a.dev)
        .raw(r#","requestDeviceTypeValue":"#)
        .number(i.r#type.into());
    out.raw(r#","requestDeviceType":"#)
        .text(device_type(i.r#type))
        .raw(r#","requestIpAddress":"","origin":"#);
    out.text(&app.site.origin).raw(r#","creationDate":"#).date(i.created);
    let key = a.key.as_ref().map(|k| String::from_utf8_lossy(k));
    out.raw(r#","key":"#).maybe_text(key.as_deref()).raw(r#","masterPasswordHash":null,"responseDate":"#);
    out.maybe_date(if key.is_some() { app.now } else { 0 });
    out.raw(if key.is_some() { r#","requestApproved":true}"# } else { r#","requestApproved":false}"# });
}

pub fn knock(app: &mut App, device: u8, body: &[u8], out: &mut Vec<u8>) -> Answer {
    let k: Knock = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    // anyone can send this, and it is stored
    if k.public_key.len() > MAX_KEY {
        return Err(UNREADABLE);
    }
    let uid = owner(app, &k.email)?.ok_or(NO_ACCOUNT)?;
    let dev = parse_uuid(&k.device_identifier).ok_or(UNREADABLE)?;
    let (rq, code) = (App::ask_id(uid), hash(k.access_code.as_bytes()));
    let info = bytes(&AskInfo { key: k.public_key, r#type: device, created: app.now });
    if app.serve(Req::Knock { uid, rq, dev, code: code.clone(), info })? != Resp::Done {
        return Err(Refusal(
            429,
            "Too many sign-in requests are pending. Approve or deny them, or try again in 15 minutes.",
        ));
    }
    app.announce(Push::account(uid, Topic::Asked, rq, app.now));
    put_ask(app, rq, app.here(uid)?.ask(uid, rq, &code).ok_or(NOT_FOUND)?, out);
    Ok(())
}

/// Waiting device looks, with its access code.
pub fn waiting(app: &App, rq: u128, code: &str, out: &mut Vec<u8>) -> Answer {
    let uid = app.asked(rq)?.ok_or(NOT_FOUND)?;
    let ask = app.here(uid)?.ask(uid, rq, &hash(code.as_bytes())).ok_or(NOT_FOUND)?;
    put_ask(app, rq, ask, out);
    Ok(())
}

pub fn pending(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    let asks = app.user(c)?.asks.pairs().into_iter().filter(|(_, a)| a.key.is_none() && a.until >= app.now);
    out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
    out.list(asks, |out, (rq, a)| put_ask(app, rq, a, out)).raw("}");
    Ok(())
}

pub fn ask(app: &App, c: &Claims, rq: u128, out: &mut Vec<u8>) -> Answer {
    put_ask(app, rq, app.user(c)?.asks.get(rq).ok_or(NOT_FOUND)?, out);
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    key: Option<String>,
    request_approved: bool,
}

pub fn answer(app: &mut App, c: &Claims, rq: u128, body: &[u8], out: &mut Vec<u8>) -> Answer {
    let r: Reply = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let key = match (r.request_approved, r.key) {
        (true, Some(key)) if !key.is_empty() => Some(key.into_bytes()),
        (true, _) => return Err(UNREADABLE),
        (false, _) => None,
    };
    ask(app, c, rq, out)?;
    let approved = key.is_some();
    app.act(c, Op::Answer { rq, key }).map_err(|_| Refusal(400, "This sign-in request has expired."))?;
    if approved {
        out.clear();
        ask(app, c, rq, out)?;
        app.announce(Push::guest(c.uid, rq, app.now));
    }
    Ok(())
}

fn device_type(n: u8) -> &'static str {
    match n {
        0 => "Android",
        1 => "iOS",
        2 => "Chrome Extension",
        3 => "Firefox Extension",
        4 => "Opera Extension",
        5 => "Edge Extension",
        6 => "Windows",
        7 => "macOS",
        8 => "Linux",
        9 => "Chrome",
        10 => "Firefox",
        11 => "Opera",
        12 => "Edge",
        14 => "Unknown Browser",
        17 => "Safari",
        19 => "Vivaldi Extension",
        20 => "Safari Extension",
        _ => "Unknown",
    }
}
