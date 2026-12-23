//! Accounts, sign-in, devices, passkeys.

use crate::app::{Answer, App, Keys, NOT_FOUND, Profile, Refusal, SIGNED_OUT, UNREADABLE};
use crate::hub::{Push, Topic};
use crate::json::Put;
use crate::text::{b64, parse_uuid, put_b64, unb64_exact, uuid_text};
use crate::vault;
use crate::webauthn::{Assertion, Registration};
use nuthatch_core::crypto::{hash, random};
use nuthatch_core::model::{TOKEN_LIFE, TOUCH_LIFE};
use nuthatch_core::state::{Ask, Asserted, Claims, Device, Op, Passkey, Req, Resp, User};
use nuthatch_core::token::{SEALED, access, challenge, invitation, open_invitation};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::borrow::Cow;

const FAILED: Refusal = Refusal(400, "The server did not accept this passkey. Try again.");
/// characters, as on Bitwarden's server
const MAX_NAME: usize = 50;
/// characters of a public key; one for RSA with 4096 bits has 736
const MAX_KEY: usize = 4096;

/// `Device::info` in the core.
#[derive(Serialize, Deserialize)]
struct DeviceInfo {
    name: String,
    r#type: u8,
    created: u64,
}

/// `Passkey::info` in the core.
#[derive(Serialize, Deserialize)]
struct PasskeyInfo {
    /// credential id, base64url
    id: String,
    name: String,
    created: u64,
}

/// `Passkey::wrapped`: the vault key under a key only this passkey's PRF output opens.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Wrapped {
    encrypted_user_key: String,
    encrypted_public_key: String,
    encrypted_private_key: String,
}

/// `Ask::info` in the core.
#[derive(Serialize, Deserialize)]
struct AskInfo {
    /// the waiting device's public key; the approver seals the vault key to it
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

// Invitations

/// One address, however it is typed. None: nobody can have it, and PostgreSQL, which refuses some text, never sees it.
fn normal(email: &str) -> Option<String> {
    let email = email.trim().to_lowercase();
    let (name, place) = email.split_once('@')?;
    // it ends up in tokens and headers
    let plain = email.len() <= 254 && !email.contains(|c: char| c.is_whitespace() || c.is_control());
    (plain && !name.is_empty() && !place.is_empty()).then_some(email)
}

fn owner(app: &App, email: &str) -> Answer<Option<u128>> {
    normal(email).map_or(Ok(None), |email| app.owner(&email))
}

/// What an invitation signs of the address.
fn digest(email: &str) -> u128 {
    u128::from_be_bytes(*hash(email.as_bytes()).first_chunk().expect("a hash is longer"))
}

/// A link that makes one account: its id, its email address and an end, signed. Nothing is stored. A used link is one
/// whose account exists. None: that is no address.
pub fn invite(origin: &str, keys: &Keys, email: &str, until: u64) -> Option<String> {
    let email = normal(email)?;
    let sealed = invitation(&keys.invitation, App::id(), digest(&email), until);
    Some(format!("{origin}/#invite={}&email={}", b64(&sealed), utf8_percent_encode(&email, NON_ALPHANUMERIC)))
}

const UNINVITED: Refusal =
    Refusal(403, "This invitation link is incomplete or has expired. Ask for a new one.");
const USED: Refusal = Refusal(403, "There is already an account with this email address. Sign in instead.");

/// The id and the end that an invitation for this address holds.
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

// Passkeys

/// A challenge is a signed time, so none is stored. `who` is zero for signing in.
fn fresh_challenge(app: &App, who: u128) -> String {
    b64(&challenge(&app.keys.challenge, App::id(), who, app.now))
}

pub fn assertion_options(app: &App, out: &mut Vec<u8>) {
    let challenge = fresh_challenge(app, 0);
    out.raw(r#"{"object":"webAuthnLoginAssertionOptions","options":{"allowCredentials":[],"extensions":null,"challenge":"#);
    out.text(&challenge).raw(r#","rpId":"#).text(&app.site.rp_id);
    out.raw(r#","timeout":"#)
        .number(TOUCH_LIFE)
        .raw(r#","userVerification":"required"},"token":"#)
        .text(&challenge);
    out.raw("}");
}

fn creation_options(app: &App, uid: u128, email: &str, have: &[String], out: &mut Vec<u8>) {
    out.raw(r#"{"options":{"challenge":"#).text(&fresh_challenge(app, uid));
    out.raw(r#","rp":{"name":"Nuthatch","id":"#).text(&app.site.rp_id);
    out.raw(r#"},"user":{"id":"#).text(&b64(&uid.to_be_bytes()));
    out.raw(r#","name":"#).text(email).raw(r#","displayName":"#).text(email);
    out.raw(r#"},"pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8},{"type":"public-key","alg":-257}],"#);
    out.raw(r#""authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"#);
    out.raw(r#""attestation":"none","timeout":"#).number(TOUCH_LIFE).raw(r#","excludeCredentials":"#);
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
    wrapped: Wrapped,
}

fn new_passkey(app: &App, new: &NewPasskey, who: u128) -> Answer<(u128, Passkey)> {
    let (made, issued) = new.registration.read(&app.site, &app.keys.challenge, who).ok_or(FAILED)?;
    if app.now > issued + TOUCH_LIFE {
        return Err(FAILED);
    }
    let passkey = Passkey {
        used: 0,
        public: made.public,
        info: bytes(&PasskeyInfo { id: b64(&made.id), name: new.name.clone(), created: app.now }),
        wrapped: bytes(&new.wrapped),
    };
    Ok((made.cred, passkey))
}

pub fn passkeys(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    out.raw(r#"{"object":"list","continuationToken":null,"data":"#);
    out.list(app.user(c)?.passkeys.pairs(), |out, (cred, p)| {
        let (i, w): (PasskeyInfo, Wrapped) = (info(&p.info), info(&p.wrapped));
        out.raw(r#"{"object":"webauthnCredential","prfStatus":0,"id":"#)
            .id(cred)
            .raw(r#","name":"#)
            .text(&i.name);
        out.raw(r#","creationDate":"#).date(i.created);
        out.raw(r#","encryptedUserKey":"#).text(&w.encrypted_user_key);
        out.raw(r#","encryptedPublicKey":"#).text(&w.encrypted_public_key).raw("}");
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
        return Err(Refusal(400, "This is your last passkey. Add another one before you remove it."));
    }
    app.act(c, Op::DropPasskey { cred })?;
    app.announce(Push::account(c.uid, Topic::SignedOut, 0, app.now));
    Ok(())
}

// Joining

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
    // the page binds the account's keys to its id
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

/// `User::keys` in the core, as the account page sent it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Keyring<'a> {
    /// names the vault key, so that an app can tell an old one
    #[serde(borrow)]
    user_key_id: Cow<'a, str>,
    /// key pair, signing keys and signed state, all wrapped by the vault key; returned as sent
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

    /// what older response fields repeat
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

// Signing in

#[derive(Default)]
struct Grant<'a> {
    kind: Cow<'a, str>,
    refresh: Cow<'a, str>,
    username: Cow<'a, str>,
    /// access code of a request to join; no password exists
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

/// What a device keeps to get new access tokens: account, device, secret.
const REFRESH: usize = 16 + 16 + 32;

pub fn token(app: &mut App, body: &[u8], out: &mut Vec<u8>) -> Answer {
    let g = Grant::read(body);
    if g.kind == "refresh_token" {
        let b = unb64_exact::<REFRESH>(g.refresh.as_bytes()).ok_or(SIGNED_OUT)?;
        let id = |at: usize| u128::from_be_bytes(b[at..at + 16].try_into().expect("sixteen bytes"));
        return match app.serve(Req::Refresh { uid: id(0), dev: id(16), secret: hash(&b[32..]) })? {
            Resp::Token(c) => {
                out.raw(r#"{"access_token":""#);
                put_token(app, &c, &g.client, out);
                out.raw(r#"","expires_in":"#).number(TOKEN_LIFE / 1000);
                out.raw(r#","token_type":"Bearer","scope":"api offline_access","refresh_token":"#)
                    .text(&g.refresh);
                out.raw("}");
                Ok(())
            }
            _ => Err(SIGNED_OUT),
        };
    }

    let secret: [u8; 32] = random();
    let device = || Device {
        secret: hash(&secret),
        info: bytes(&DeviceInfo {
            name: g.device_name.chars().take(64).collect(),
            r#type: g.device_type.parse().unwrap_or(0),
            created: app.now,
        }),
    };
    let dev = parse_uuid(&g.device).ok_or(UNREADABLE)?;
    let mut approved = None;
    let (request, cred) = match &*g.kind {
        "webauthn" => {
            let sent: Assertion = serde_json::from_str(&g.response).map_err(|_| UNREADABLE)?;
            let seen = sent.read(&app.site, &app.keys.challenge).ok_or(FAILED)?;
            let public = app.here(seen.uid)?.passkey(seen.uid, seen.cred).ok_or(FAILED)?.public.clone();
            if !seen.signed_by(&public) {
                return Err(FAILED);
            }
            let by = Asserted { uid: seen.uid, cred: seen.cred, public, issued: seen.issued };
            (Req::Login { by, dev, device: device() }, Some(seen.cred))
        }
        // approval by another device travels as a password sign-in
        "password" if !g.request.is_empty() => {
            let uid = owner(app, &g.username)?.ok_or(NOT_APPROVED)?;
            let rq = parse_uuid(&g.request).ok_or(UNREADABLE)?;
            let code = hash(g.code.as_bytes());
            approved = app.here(uid)?.ask(uid, rq, &code).and_then(|ask| ask.key.clone());
            (Req::Enter { uid, rq, code, device: device() }, None)
        }
        "password" => {
            return Err(Refusal(
                400,
                "This server does not use passwords. Log in with a passkey or with another device.",
            ));
        }
        _ => return Err(Refusal(400, "This server does not support this way to sign in.")),
    };
    let Resp::Token(c) = app.serve(request)? else {
        return Err(if cred.is_some() { FAILED } else { NOT_APPROVED });
    };

    let u = app.user(&c)?;
    let keys = Keyring::of(u);
    out.raw(r#"{"access_token":""#);
    put_token(app, &c, &g.client, out);
    out.raw(r#"","refresh_token":""#);
    put_b64(out, &[&c.uid.to_be_bytes()[..], &c.dev.to_be_bytes(), &secret].concat());
    out.raw(r#"","expires_in":"#).number(TOKEN_LIFE / 1000);
    out.raw(r#","token_type":"Bearer","scope":"api offline_access","unofficialServer":true"#);
    // apps insist on key-stretching settings even where no password exists
    out.raw(r#","Kdf":0,"KdfIterations":600000,"KdfMemory":null,"KdfParallelism":null"#);
    out.raw(r#","ForcePasswordReset":false,"ResetMasterPassword":false,"MasterPasswordPolicy":null"#);
    // Android opens the vault with the approved key, which it has already, only when it finds one here too
    let android = matches!(&*g.device_type, "0" | "16");
    if let Some(key) = approved.filter(|_| android) {
        out.raw(r#","Key":"#).text(&String::from_utf8_lossy(&key));
    }
    out.raw(r#","PrivateKey":"#).text(&keys.pair().wrapped_private_key);
    out.raw(r#","AccountKeys":"#).raw(keys.account_keys.get());
    out.raw(r#","UserDecryptionOptions":{"Object":"userDecryptionOptions","HasMasterPassword":false,"UserKeyId":"#);
    out.text(&keys.user_key_id);
    // Without one of these, apps want the account to choose a password first. Android would ask for approval again
    // each time a vault with the first is locked.
    out.raw(if android {
        r#","KeyConnectorOption":{"KeyConnectorUrl":""}"#
    } else {
        r#","TrustedDeviceOption":{"HasAdminApproval":false,"HasLoginApprovingDevice":true,"HasManageResetPasswordPermission":false,"IsTdeOffboarding":false,"EncryptedPrivateKey":null,"EncryptedUserKey":null}"#
    });
    if let Some(p) = cred.and_then(|cred| u.passkeys.get(cred)) {
        let (i, w): (PasskeyInfo, Wrapped) = (info(&p.info), info(&p.wrapped));
        out.raw(r#","WebAuthnPrfOption":{"EncryptedPrivateKey":"#).text(&w.encrypted_private_key);
        out.raw(r#","EncryptedUserKey":"#).text(&w.encrypted_user_key);
        out.raw(r#","CredentialId":"#).text(&i.id).raw(r#","Transports":[]}"#);
    }
    out.raw("}}");
    app.signed_in(c.dev);
    Ok(())
}

const NO_ACCOUNT: Refusal = Refusal(404, "No account on this server has this email address.");

const NOT_APPROVED: Refusal =
    Refusal(400, "This sign-in request was not approved. Start again and approve it on another device.");

/// Three parts, like the token apps expect. They read the first two; this server reads only the third.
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
        device: String,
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
        device: uuid_text(c.dev),
        scope: ["api", "offline_access"],
        amr: ["Application"],
    };
    put_b64(out, br#"{"alg":"BLAKE3","typ":"JWT"}"#);
    out.push(b'.');
    put_b64(out, &bytes(&said));
    out.push(b'.');
    put_b64(out, &access(&app.keys.access, c));
}

// The account

/// Extensions obey the policies of an organization whose invitation the user has accepted, and show it nowhere until
/// it confirms them. Nothing else a server can send takes away what it does not offer.
const POLICY_HOLDER: &str = r#"{"object":"profileOrganization","id":"00000000-0000-4000-8000-000000000000","name":"Nuthatch","status":1,"type":2,"enabled":true,"usePolicies":true,"productTierType":0,"permissions":{}}"#;

/// Policies, by the apps' numbers.
const NO_SEND: u8 = 6;
const NO_PIN: u8 = 14;

fn policies(kind: u8) -> &'static [u8] {
    match kind {
        // Chromium signs in with a passkey; a PIN would be a weaker key to the same vault
        2 | 4 | 5 | 19 => &[NO_SEND, NO_PIN],
        // Firefox, Safari and desktop apps need approval for each sign-in, which a PIN spares
        3 | 20 | 6..=8 => &[NO_SEND],
        _ => &[],
    }
}

fn put_policy(out: &mut Vec<u8>, policy: u8) {
    out.raw(r#"{"object":"policy","id":"#).id(policy.into());
    out.raw(r#","organizationId":"00000000-0000-4000-8000-000000000000","type":"#).number(policy.into());
    out.raw(r#","data":null,"enabled":true,"canToggleState":false,"revisionDate":"2026-01-01T00:00:00Z"}"#);
}

/// Which app the device runs, by the apps' numbers.
fn kind(u: &User, c: &Claims) -> u8 {
    u.devices.get(c.dev).map_or(14, |d| info::<DeviceInfo>(&d.info).r#type)
}

fn put_profile(u: &User, c: &Claims, out: &mut Vec<u8>) {
    let (p, keys) = (Profile::of(u), Keyring::of(u));
    out.raw(r#"{"object":"profile","id":"#).id(c.uid);
    out.raw(r#","name":"#).maybe_text(p.name.as_deref()).raw(r#","email":"#).text(&p.email);
    out.raw(r#","emailVerified":true,"premium":true,"premiumFromOrganization":false,"culture":"en-US","twoFactorEnabled":false,"key":null"#);
    out.raw(r#","privateKey":"#).text(&keys.pair().wrapped_private_key);
    out.raw(r#","accountKeys":"#).raw(keys.account_keys.get());
    // apps sign out when this changes, and so does the server
    out.raw(r#","securityStamp":"#).id(u128::from(u.epoch) + 1);
    // apps show setup tips, and ask for the profile again each time they open, until 30 days after creation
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

/// The avatar and the name are set by separate requests, each holding one of the two.
pub fn set_profile(app: &mut App, c: &Claims, body: &[u8], avatar: bool, out: &mut Vec<u8>) -> Answer {
    let sent: ProfileSent = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let mut p = Profile::of(app.user(c)?);
    if avatar {
        p.color = sent.avatar_color
    } else {
        // every token holds it, and a request with a long token is refused
        if sent.name.as_ref().is_some_and(|n| n.chars().count() > MAX_NAME) {
            return Err(Refusal(400, "This name is too long. It can have up to 50 characters."));
        }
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
    app.synced(c.dev);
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
        let (i, w): (PasskeyInfo, Wrapped) = (info(&p.info), info(&p.wrapped));
        out.raw(r#"{"encryptedPrivateKey":"#).text(&w.encrypted_private_key);
        out.raw(r#","encryptedUserKey":"#).text(&w.encrypted_user_key);
        out.raw(r#","credentialId":"#).text(&i.id).raw(r#","transports":[]}"#);
    });
    out.raw("}}");
    Ok(())
}

/// Milliseconds a code is shown. It works for as long again.
const CODE_LIFE: u64 = 300_000;

/// An app asks for a code before it exports the vault, and believes the server emailed it. Here the
/// account page shows it. The app alone acts on it: nothing on the server opens with this code.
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
    Err(Refusal(400, "This is not the current code. You can find it on the account page."))
}

pub const DOMAINS: &str = r#"{"object":"domains","equivalentDomains":[],"globalEquivalentDomains":[]}"#;

pub fn leave(app: &mut App, c: &Claims) -> Answer {
    app.act(c, Op::Leave).map_err(|e| match e.0 {
        // 403 would sign the app out without a word
        403 => Refusal(400, "You can delete your account only on the account page."),
        _ => e,
    })?;
    app.erased.push((c.uid, None));
    app.announce(Push::account(c.uid, Topic::SignedOut, 0, app.now));
    Ok(())
}

// Devices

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
    out.list(u.devices.pairs(), |out, (dev, d)| put_device(dev, d, &asks, out)).raw("}");
    Ok(())
}

pub fn device(app: &App, c: &Claims, dev: u128, out: &mut Vec<u8>) -> Answer {
    let u = app.user(c)?;
    put_device(dev, u.devices.get(dev).ok_or(NOT_FOUND)?, &u.asks.pairs(), out);
    Ok(())
}

/// Apps on Android and iOS, by the apps' numbers.
fn is_phone(d: &Device) -> bool {
    info::<DeviceInfo>(&d.info).r#type <= 1
}

/// Whether a phone other than the one that caused it is to hear of this. After everything was signed out there is no
/// telling.
pub fn concerns_phones(app: &App, push: &Push) -> bool {
    // apps that wait for an approval ask for it themselves, and the relay cannot reach one device alone
    if push.guest || push.only.is_some() {
        return false;
    }
    if push.topic == Topic::SignedOut {
        return true;
    }
    let devices = app.peek(push.uid).map(|u| u.devices.pairs());
    devices.unwrap_or_default().iter().any(|(dev, d)| Some(*dev) != push.by && is_phone(d))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Address {
    push_token: String,
}

/// Where Apple or Google reaches this device. An app that is refused asks again when it starts next: so push works
/// soon after it is turned on.
pub fn set_address(app: &App, c: &Claims, body: &[u8]) -> Answer {
    let sent: Address = serde_json::from_slice(body).map_err(|_| UNREADABLE)?;
    let device = app.user(c)?.devices.get(c.dev).ok_or(NOT_FOUND)?;
    let phones = app.phones.as_ref().filter(|_| is_phone(device)).ok_or(NOT_FOUND)?;
    phones.register(c.uid, c.dev, info::<DeviceInfo>(&device.info).r#type, sent.push_token);
    Ok(())
}

pub fn clear_address(app: &App, c: &Claims) {
    if let Some(phones) = &app.phones {
        phones.forget(c.uid, c.dev);
    }
}

pub fn drop_device(app: &mut App, c: &Claims, dev: u128) -> Answer {
    let phone = app.user(c)?.devices.get(dev).is_some_and(is_phone);
    app.act(c, Op::DropDevice { dev })?;
    if let Some(phones) = app.phones.as_ref().filter(|_| phone) {
        phones.forget(c.uid, dev);
    }
    app.announce(Push::device(c.uid, dev, Topic::SignedOut, app.now));
    Ok(())
}

// Requests to join from another device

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
            "Too many sign-in requests are waiting. Answer them, or try again in 15 minutes.",
        ));
    }
    app.announce(Push::account(uid, Topic::Asked, rq, app.now));
    put_ask(app, rq, app.here(uid)?.ask(uid, rq, &code).ok_or(NOT_FOUND)?, out);
    Ok(())
}

/// The waiting device looks, with its access code.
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
    app.act(c, Op::Answer { rq, key })
        .map_err(|_| Refusal(400, "This sign-in request has expired. Start again on the other device."))?;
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
        16 => "Android",
        17 => "Safari",
        19 => "Vivaldi Extension",
        20 => "Safari Extension",
        _ => "Unknown",
    }
}
