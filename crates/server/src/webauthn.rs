//! Trusted: turns a browser's passkey response into facts the core can use.

use crate::text::unb64;
use nuthatch_core::crypto::{Alg, Key, hash, sha256, verify};
use nuthatch_core::token::open_challenge;
use serde::Deserialize;

/// Where the official browser extension runs: Chrome, its beta, Edge, Opera.
const EXTENSIONS: [&str; 4] = [
    "chrome-extension://nngceckbapebfimnlniiiahkandclblb",
    "chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk",
    "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh",
    "chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn",
];

const USER_PRESENT: u8 = 1;
const USER_VERIFIED: u8 = 4;
const HAS_CREDENTIAL: u8 = 64;

/// first byte of a stored public key: never change
const ES256: u8 = 1;
const ED25519: u8 = 2;
const RS256: u8 = 3;

pub struct Site {
    /// `https://vault.example.org`
    pub origin: String,
    /// host of `origin`, exactly: the extension derives the same
    pub rp_id: String,
}

#[derive(Deserialize)]
struct ClientData {
    r#type: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assertion {
    raw_id: String,
    response: AssertionResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssertionResponse {
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data: String,
    signature: String,
    user_handle: Option<String>,
}

/// As the account page sends it: the browser has already taken the attestation apart.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data: String,
    /// `SubjectPublicKeyInfo`
    public_key: String,
    public_key_algorithm: i32,
}

pub struct Seen {
    pub uid: u128,
    pub cred: u128,
    pub issued: u64,
    signed: Vec<u8>,
    signature: Vec<u8>,
}

pub struct Made {
    pub cred: u128,
    pub id: Vec<u8>,
    pub public: Vec<u8>,
}

/// A passkey's id in the core: the front of its credential id's hash.
fn cred(id: &[u8]) -> u128 {
    u128::from_be_bytes(hash(id)[..16].try_into().expect("a hash is longer"))
}

/// Checks everything but the signature: who made the challenge, for what page, and that the user was there.
fn check(site: &Site, key: &Key, kind: &str, who: u128, client: &[u8], auth: &[u8]) -> Option<u64> {
    let data: ClientData = serde_json::from_slice(client).ok()?;
    let origin = data.origin == site.origin || EXTENSIONS.contains(&data.origin.as_str());
    if data.r#type != kind || !origin || data.cross_origin {
        return None;
    }
    let flags = *auth.get(32)?;
    if auth[..32] != sha256(site.rp_id.as_bytes()) || flags & USER_PRESENT == 0 || flags & USER_VERIFIED == 0
    {
        return None;
    }
    open_challenge(key, &unb64(&data.challenge)?, who)
}

impl Assertion {
    pub fn read(&self, site: &Site, key: &Key) -> Option<Seen> {
        let r = &self.response;
        let client = unb64(&r.client_data)?;
        let mut signed = unb64(&r.authenticator_data)?;
        let issued = check(site, key, "webauthn.get", 0, &client, &signed)?;
        signed.extend_from_slice(&sha256(&client));
        Some(Seen {
            uid: u128::from_be_bytes(unb64(r.user_handle.as_deref()?)?.try_into().ok()?),
            cred: cred(&unb64(&self.raw_id)?),
            issued,
            signed,
            signature: unb64(&r.signature)?,
        })
    }
}

impl Seen {
    pub fn signed_by(&self, public: &[u8]) -> bool {
        let Some((alg, key)) = public.split_first() else {
            return false;
        };
        let alg = match *alg {
            ES256 => Alg::Es256,
            ED25519 => Alg::Ed25519,
            RS256 => Alg::Rs256,
            _ => return false,
        };
        verify(&alg, key, &self.signed, &self.signature)
    }
}

impl Registration {
    /// who: the account this passkey is for
    pub fn read(&self, site: &Site, key: &Key, who: u128) -> Option<(Made, u64)> {
        let client = unb64(&self.client_data)?;
        let auth = unb64(&self.authenticator_data)?;
        let issued = check(site, key, "webauthn.create", who, &client, &auth)?;
        // after hash, flags, counter and AAGUID: length and credential id
        if auth[32] & HAS_CREDENTIAL == 0 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes(auth.get(53..55)?.try_into().ok()?));
        let id = auth.get(55..55 + len)?.to_vec();
        let alg = match self.public_key_algorithm {
            -7 => ES256,
            -8 => ED25519,
            -257 => RS256,
            _ => return None,
        };
        let mut public = vec![alg];
        public.extend(unb64(&self.public_key)?);
        (!id.is_empty()).then(|| (Made { cred: cred(&id), id, public }, issued))
    }
}
