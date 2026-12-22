//! Trusted: every call into AWS-LC and BLAKE3, and what the proofs believe about them.
//!
//! - `hash2` is BLAKE3 of its two arguments joined.
//! - `Key::tag` is BLAKE3 with a key; `Key::check` compares in constant time.
//!
//! That nobody finds two inputs with one hash, or a tag without the key, is assumed in words, never used by a proof.
//!
//! What only this server reads is BLAKE3. SHA-256, SHA-1 and the signatures are what WebAuthn and WebSocket ask for.

use aws_lc_rs::{digest, rand, signature};
use vstd::prelude::*;

verus! {

pub const TAG: usize = 32;

pub uninterp spec fn hash_of(m: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn tag_of(key: Seq<u8>, m: Seq<u8>) -> Seq<u8>;

#[verifier::external_body]
pub fn hash2(a: &[u8], b: &[u8]) -> (h: Vec<u8>)
    ensures
        h@ == hash_of(a@ + b@),
        h.len() == TAG,
{
    blake3::Hasher::new().update(a).update(b).finalize().as_bytes().to_vec()
}

#[verifier::external_body]
pub struct Key {
    key: [u8; 32],
}

impl Key {
    pub uninterp spec fn view(&self) -> Seq<u8>;

    /// One key per use, all from one secret. `purpose` is the same for ever, and nothing else in the world uses it.
    #[verifier::external_body]
    pub fn derive(secret: &[u8], purpose: &str) -> Key {
        Key { key: blake3::derive_key(purpose, secret) }
    }

    #[verifier::external_body]
    pub fn tag(&self, m: &[u8]) -> (t: Vec<u8>)
        ensures
            t@ == tag_of(self@, m@),
            t.len() == TAG,
    {
        blake3::keyed_hash(&self.key, m).as_bytes().to_vec()
    }

    #[verifier::external_body]
    pub fn check(&self, m: &[u8], tag: &[u8]) -> (ok: bool)
        ensures
            ok == (tag@ == tag_of(self@, m@)),
    {
        // comparing with a `blake3::Hash` takes the same time wherever the two differ
        <[u8; TAG]>::try_from(tag).is_ok_and(|tag| blake3::keyed_hash(&self.key, m) == tag)
    }
}

} // verus!

pub fn hash(m: &[u8]) -> Vec<u8> {
    hash2(m, &[])
}

pub fn sha256(m: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, m).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// WebSocket handshake only: RFC 6455 fixes the hash.
pub fn sha1(m: &[u8]) -> [u8; 20] {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, m).as_ref().try_into().expect("SHA-1 is 20 bytes")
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
    signature::UnparsedPublicKey::new(alg, public).verify(msg, sig).is_ok()
}
