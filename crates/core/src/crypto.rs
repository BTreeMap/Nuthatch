//! Trusted: every call into AWS-LC, and what the proofs believe about it.
//!
//! - `hash2` is SHA-384 of its two arguments joined.
//! - `Key::tag` is HMAC-SHA-384; `Key::check` compares in constant time.
//!
//! That nobody finds two inputs with one hash, or a tag without the key, is assumed in words, never used by a proof.

use aws_lc_rs::{constant_time, digest, hmac, rand, signature};
use vstd::prelude::*;

verus! {

pub const TAG: usize = 48;

pub uninterp spec fn sha384(m: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn hmac384(key: Seq<u8>, m: Seq<u8>) -> Seq<u8>;

#[verifier::external_body]
pub fn hash2(a: &[u8], b: &[u8]) -> (h: Vec<u8>)
    ensures
        h@ == sha384(a@ + b@),
        h.len() == TAG,
{
    let mut c = digest::Context::new(&digest::SHA384);
    c.update(a);
    c.update(b);
    c.finish().as_ref().to_vec()
}

#[verifier::external_body]
pub struct Key {
    key: hmac::Key,
}

impl Key {
    pub uninterp spec fn view(&self) -> Seq<u8>;

    /// one key per use, all from one secret
    #[verifier::external_body]
    pub fn derive(secret: &[u8], label: &[u8]) -> Key {
        let root = hmac::Key::new(hmac::HMAC_SHA384, secret);
        Key { key: hmac::Key::new(hmac::HMAC_SHA384, hmac::sign(&root, label).as_ref()) }
    }

    #[verifier::external_body]
    pub fn tag(&self, m: &[u8]) -> (t: Vec<u8>)
        ensures
            t@ == hmac384(self@, m@),
            t.len() == TAG,
    {
        hmac::sign(&self.key, m).as_ref().to_vec()
    }

    #[verifier::external_body]
    pub fn check(&self, m: &[u8], tag: &[u8]) -> (ok: bool)
        ensures
            ok == (tag@ == hmac384(self@, m@)),
    {
        constant_time::verify_slices_are_equal(hmac::sign(&self.key, m).as_ref(), tag).is_ok()
    }
}

} // verus!

pub fn hash(m: &[u8]) -> Vec<u8> {
    hash2(m, &[])
}

pub fn sha256(m: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, m)
        .as_ref()
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

/// WebSocket handshake only: RFC 6455 fixes the hash.
pub fn sha1(m: &[u8]) -> [u8; 20] {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, m)
        .as_ref()
        .try_into()
        .expect("SHA-1 is 20 bytes")
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    // without randomness no secret is safe to make
    rand::fill(&mut b).expect("system randomness");
    b
}

pub enum Alg {
    Es256,
    Ed25519,
    Rs256,
}

/// Does `sig` over `msg` verify under this public key (point, 32 bytes, or DER)?
pub fn verify(alg: &Alg, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let alg: &dyn signature::VerificationAlgorithm = match alg {
        Alg::Es256 => &signature::ECDSA_P256_SHA256_ASN1,
        Alg::Ed25519 => &signature::ED25519,
        Alg::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
    };
    signature::UnparsedPublicKey::new(alg, public)
        .verify(msg, sig)
        .is_ok()
}
