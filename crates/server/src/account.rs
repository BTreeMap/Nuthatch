//! Accounts, sign-in, devices, passkeys.

use crate::app::{Answer, App, Keys, NOT_FOUND, Profile, Refusal, SIGNED_OUT, UNREADABLE, normal};
use crate::hub::{Push, Topic};
use crate::json::Put;
use crate::text::{b64, parse_uuid, put_b64, unb64, unb64_exact, uuid_text};
use crate::vault;
use crate::webauthn::{Assertion, Registration};
use nuthatch_core::crypto::{hash, random};
use nuthatch_core::model::{ASK_LIFE, TOKEN_LIFE, TOUCH_LIFE};
use nuthatch_core::state::{Ask, Asserted, Claims, Device, Op, Passkey, Req, Resp, User};
use nuthatch_core::token::{access, challenge, invitation, open_invitation};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::borrow::Cow;

const FAILED: Refusal = Refusal(400, "The passkey was not accepted. Try again.");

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

/// A link that makes one account. The account's id is in it, so using it twice cannot make two.
pub fn invite(origin: &str, keys: &Keys, until: u64) -> String {
    format!("{origin}/#invite={}", b64(&invitation(&keys.invitation, App::id(), until)))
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
    app.pushes.push(Push::account(c.uid, Topic::Vault, 0, app.now));
    Ok(())
}

pub fn drop_passkey(app: &mut App, c: &Claims, cred: u128) -> Answer {
    if app.user(c)?.passkeys.len() == 1 {
        return Err(Refusal(400, "This is your only passkey. Add another one first."));
    }
    app.act(c, Op::DropPasskey { cred })?;
    app.pushes.push(Push::account(c.uid, Topic::SignedOut, 0, app.now));
    Ok(())
}

// Joining

fn invited(app: &App, invite: &str) -> Answer<(u128, u64)> {
    let bytes = unb64(invite).ok_or(UNREADABLE)?;
    match open_invitation(&app.keys.invitation, &bytes) {
        Some((uid, until)) if app.now < until => Ok((uid, until)),
        _ => Err(Refusal(403, "This invitation has ended. Ask for a new one.")),
    }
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
    let (uid, _) = invited(app, &ask.invite)?;
    creation_options(app, uid, &usable(app, &ask.email)?, &[], out);
    // the page binds the account's keys to its id
    out.truncate(out.len() - 1);
    out.raw(r#","userId":"#).id(uid).raw("}");
    Ok(())
}

fn usable(app: &App, email: &str) -> Answer<String> {
    let email = normal(email);
    match email.split_once('@') {
        Some((a, b)) if !a.is_empty() && !b.is_empty() && email.len() <= 254 => {}
        _ => return Err(Refusal(400, "Enter an email address.")),
    }
    if app.emails.contains_key(&email) {
        return Err(Refusal(400, "This email address already has an account here."));
    }
    Ok(email)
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
    let (uid, until) = invited(app, &join.invite)?;
    let email = usable(app, &join.email)?;
    Keyring::read(join.keys.get().as_bytes()).ok_or(UNREADABLE)?;
    let (cred, passkey) = new_passkey(app, &join.passkey, uid)?;
    let profile = Profile { email: email.clone(), name: None, color: None, created: app.now }.bytes();
    let keys = join.keys.get().as_bytes().to_vec();
    match app.serve(Req::Join { uid, until, profile, keys, cred, passkey }) {
        Resp::Done => {
            app.emails.insert(email, uid);
            Ok(())
        }
        _ => Err(Refusal(403, "This invitation has been used.")),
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
        return match app.serve(Req::Refresh { uid: id(0), dev: id(16), secret: hash(&b[32..]) }) {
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
    let (request, cred) = match &*g.kind {
        "webauthn" => {
            let sent: Assertion = serde_json::from_str(&g.response).map_err(|_| UNREADABLE)?;
            let seen = sent.read(&app.site, &app.keys.challenge).ok_or(FAILED)?;
            let public = app.engine().state().passkey(seen.uid, seen.cred).ok_or(FAILED)?.public.clone();
            if !seen.signed_by(&public) {
                return Err(FAILED);
            }
            let by = Asserted { uid: seen.uid, cred: seen.cred, public, issued: seen.issued };
            (Req::Login { by, dev, device: device() }, Some(seen.cred))
        }
        // approval by another device travels as a password sign-in
        "password" if !g.request.is_empty() => {
            let uid = *app.emails.get(&normal(&g.username)).ok_or(NOT_APPROVED)?;
            let rq = parse_uuid(&g.request).ok_or(UNREADABLE)?;
            (Req::Enter { uid, rq, code: hash(g.code.as_bytes()), device: device() }, None)
        }
        "password" => {
            return Err(Refusal(400, "This server has no passwords. Use a passkey, or log in with device."));
        }
        _ => return Err(Refusal(400, "This way of signing in is not supported.")),
    };
    let Resp::Token(c) = app.serve(request) else {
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
    out.raw(r#","PrivateKey":"#).text(&keys.pair().wrapped_private_key);
    out.raw(r#","AccountKeys":"#).raw(keys.account_keys.get());
    out.raw(r#","UserDecryptionOptions":{"Object":"userDecryptionOptions","HasMasterPassword":false,"UserKeyId":"#);
    out.text(&keys.user_key_id);
    // without this Android takes the account for one that still has to choose a password
    out.raw(r#","TrustedDeviceOption":{"HasAdminApproval":false,"HasLoginApprovingDevice":true,"HasManageResetPasswordPermission":false,"IsTdeOffboarding":false,"EncryptedPrivateKey":null,"EncryptedUserKey":null}"#);
    if let Some(p) = cred.and_then(|cred| u.passkeys.get(cred)) {
        let (i, w): (PasskeyInfo, Wrapped) = (info(&p.info), info(&p.wrapped));
        out.raw(r#","WebAuthnPrfOption":{"EncryptedPrivateKey":"#).text(&w.encrypted_private_key);
        out.raw(r#","EncryptedUserKey":"#).text(&w.encrypted_user_key);
        out.raw(r#","CredentialId":"#).text(&i.id).raw(r#","Transports":[]}"#);
    }
    out.raw("}}");
    app.asks.retain(|rq, _| parse_uuid(&g.request) != Some(*rq));
    Ok(())
}

const NOT_APPROVED: Refusal = Refusal(400, "The request was not approved. Try again.");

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
    put_b64(out, br#"{"alg":"HS384","typ":"JWT"}"#);
    out.push(b'.');
    put_b64(out, &bytes(&said));
    out.push(b'.');
    put_b64(out, &access(&app.keys.access, c));
}

// The account

pub fn put_profile(u: &User, uid: u128, out: &mut Vec<u8>) {
    let (p, keys) = (Profile::of(u), Keyring::of(u));
    out.raw(r#"{"object":"profile","id":"#).id(uid);
    out.raw(r#","name":"#).maybe_text(p.name.as_deref()).raw(r#","email":"#).text(&p.email);
    out.raw(r#","emailVerified":true,"premium":true,"premiumFromOrganization":false,"culture":"en-US","twoFactorEnabled":false,"key":null"#);
    out.raw(r#","privateKey":"#).text(&keys.pair().wrapped_private_key);
    out.raw(r#","accountKeys":"#).raw(keys.account_keys.get());
    // apps sign out when this changes, and so does the server
    out.raw(r#","securityStamp":"#).id(u128::from(u.epoch) + 1);
    out.raw(r#","avatarColor":"#).maybe_text(p.color.as_deref()).raw(r#","creationDate":"#).date(p.created);
    out.raw(r#","forcePasswordReset":false,"usesKeyConnector":false,"organizations":[],"organizationsNew":[],"providers":[],"providerOrganizations":[]}"#);
}

pub fn profile(app: &App, c: &Claims, out: &mut Vec<u8>) -> Answer {
    put_profile(app.user(c)?, c.uid, out);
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
        p.name = sent.name.filter(|n| !n.is_empty())
    }
    let rev = app.act(c, Op::Profile { profile: p.bytes() })?;
    app.pushes.push(Push::vault(c, Topic::Vault, 0, rev));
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

pub fn sync(app: &App, c: &Claims, domains: bool, out: &mut Vec<u8>) -> Answer {
    let u = app.user(c)?;
    out.raw(r#"{"object":"sync","profile":"#);
    put_profile(u, c.uid, out);
    out.push(b',');
    vault::put_all(u, out);
    out.raw(r#","collections":[],"policies":[],"policiesNew":[],"sends":[]"#);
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

pub const DOMAINS: &str = r#"{"object":"domains","equivalentDomains":[],"globalEquivalentDomains":[]}"#;

pub fn leave(app: &mut App, c: &Claims) -> Answer {
    let email = Profile::of(app.user(c)?).email;
    app.act(c, Op::Leave)?;
    app.emails.remove(&email);
    app.pushes.push(Push::account(c.uid, Topic::SignedOut, 0, app.now));
    Ok(())
}

// Devices

fn put_device(dev: u128, d: &Device, asks: &[(u128, &Ask)], out: &mut Vec<u8>) {
    let i: DeviceInfo = info(&d.info);
    out.raw(r#"{"object":"device","id":"#).id(dev).raw(r#","identifier":"#).id(dev);
    out.raw(r#","name":"#).text(&i.name).raw(r#","type":"#).number(i.r#type.into());
    out.raw(r#","creationDate":"#).date(i.created).raw(r#","lastActivityDate":null,"isTrusted":false"#);
    out.raw(r#","encryptedUserKey":null,"encryptedPublicKey":null,"devicePendingAuthRequest":"#);
    match asks.iter().find(|(_, a)| a.dev == dev && a.key.is_none()) {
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

pub fn drop_device(app: &mut App, c: &Claims, dev: u128) -> Answer {
    app.act(c, Op::DropDevice { dev })?;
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
    let uid = *app.emails.get(&normal(&k.email)).ok_or(NOT_FOUND)?;
    let dev = parse_uuid(&k.device_identifier).ok_or(UNREADABLE)?;
    let (rq, code) = (App::id(), hash(k.access_code.as_bytes()));
    let info = bytes(&AskInfo { key: k.public_key, r#type: device, created: app.now });
    if app.serve(Req::Knock { uid, rq, dev, code: code.clone(), info }) != Resp::Done {
        return Err(Refusal(429, "Too many devices are waiting for approval. Try again later."));
    }
    let now = app.now;
    app.asks.retain(|_, (_, until)| *until >= now);
    app.asks.insert(rq, (uid, now + ASK_LIFE));
    app.pushes.push(Push::account(uid, Topic::Asked, rq, now));
    put_ask(app, rq, app.engine().state().ask(uid, rq, &code).ok_or(NOT_FOUND)?, out);
    Ok(())
}

/// The waiting device looks, with its access code.
pub fn waiting(app: &App, rq: u128, code: &str, out: &mut Vec<u8>) -> Answer {
    let (uid, _) = app.asks.get(&rq).ok_or(NOT_FOUND)?;
    let ask = app.engine().state().ask(*uid, rq, &hash(code.as_bytes())).ok_or(NOT_FOUND)?;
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
    app.act(c, Op::Answer { rq, key }).map_err(|_| Refusal(400, "This request has ended."))?;
    if approved {
        out.clear();
        ask(app, c, rq, out)?;
        app.pushes.push(Push::guest(c.uid, rq, app.now));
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
