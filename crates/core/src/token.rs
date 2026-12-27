//! What server signs for itself: access tokens, challenges, invitations, links to files.
//!
//! Fixed layout, 57 bytes and 32-byte tag: checking is one MAC, no parsing.

#[cfg(verus_keep_ghost)]
use crate::crypto::tag_of;
use crate::crypto::{Key, TAG};
use crate::model::{Claims, Client};
use vstd::bytes::*;
use vstd::prelude::*;
use vstd::slice::slice_subrange;

verus! {

pub const BODY: usize = 57;

pub const SEALED: usize = BODY + TAG;

const ACCESS: u8 = 1;

const CHALLENGE: u8 = 2;

const INVITATION: u8 = 3;

const LINK: u8 = 4;

const PAGE: u8 = 5;

#[derive(Clone, Copy)]
struct Fields {
    kind: u8,
    a: u128,
    b: u128,
    x: u64,
    y: u64,
    z: u64,
}

spec fn body(f: Fields) -> Seq<u8> {
    seq![f.kind] + spec_u128_to_le_bytes(f.a) + spec_u128_to_le_bytes(f.b) + spec_u64_to_le_bytes(f.x)
        + spec_u64_to_le_bytes(f.y) + spec_u64_to_le_bytes(f.z)
}

spec fn sealed(key: Seq<u8>, f: Fields) -> Seq<u8> {
    body(f) + tag_of(key, body(f))
}

fn seal(key: &Key, f: Fields) -> (out: Vec<u8>)
    ensures
        out@ == sealed(key@, f),
        out.len() == SEALED,
{
    proof {
        lemma_auto_spec_u64_to_from_le_bytes();
        lemma_auto_spec_u128_to_from_le_bytes();
    }
    let mut out = Vec::with_capacity(SEALED);
    out.push(f.kind);
    out.extend_from_slice(f.a.to_le_bytes().as_slice());
    out.extend_from_slice(f.b.to_le_bytes().as_slice());
    out.extend_from_slice(f.x.to_le_bytes().as_slice());
    out.extend_from_slice(f.y.to_le_bytes().as_slice());
    out.extend_from_slice(f.z.to_le_bytes().as_slice());
    assert(out@ =~= body(f));
    let tag = key.tag(out.as_slice());
    out.extend_from_slice(tag.as_slice());
    assert(out@ =~= sealed(key@, f));
    out
}

/// Exactly what `seal` made with this key.
fn open(key: &Key, bytes: &[u8]) -> (r: Option<Fields>)
    ensures
        match r {
            Some(f) => bytes@ == sealed(key@, f),
            None => forall|f: Fields| bytes@ != #[trigger] sealed(key@, f) || tag_of(key@, body(f)).len() != TAG,
        },
{
    proof {
        lemma_auto_spec_u64_to_from_le_bytes();
        lemma_auto_spec_u128_to_from_le_bytes();
        assert forall|f: Fields| #[trigger] body(f).len() == BODY by {}
    }
    if bytes.len() != SEALED {
        return None;
    }
    let head = slice_subrange(bytes, 0, BODY);
    if !key.check(head, slice_subrange(bytes, BODY, SEALED)) {
        proof {
            assert forall|f: Fields| bytes@ != #[trigger] sealed(key@, f) || tag_of(key@, body(f)).len() != TAG by {
                if bytes@ == sealed(key@, f) && tag_of(key@, body(f)).len() == TAG {
                    assert(head@ =~= body(f));
                    assert(bytes@.subrange(BODY as int, SEALED as int) =~= tag_of(key@, body(f)));
                }
            }
        }
        return None;
    }
    let f = Fields {
        kind: head[0],
        a: u128_from_le_bytes(slice_subrange(head, 1, 17)),
        b: u128_from_le_bytes(slice_subrange(head, 17, 33)),
        x: u64_from_le_bytes(slice_subrange(head, 33, 41)),
        y: u64_from_le_bytes(slice_subrange(head, 41, 49)),
        z: u64_from_le_bytes(slice_subrange(head, 49, 57)),
    };
    assert(head@ =~= body(f));
    assert(bytes@ =~= sealed(key@, f));
    Some(f)
}

spec fn access_fields(c: Claims) -> Fields {
    match c.client {
        Client::App { dev } => Fields { kind: ACCESS, a: c.uid, b: dev, x: c.epoch, y: c.exp, z: 0 },
        Client::Page { touched } => Fields { kind: PAGE, a: c.uid, b: 0, x: c.epoch, y: c.exp, z: touched },
    }
}

/// nothing else opens as access token
pub closed spec fn access_bytes(key: Seq<u8>, c: Claims) -> Seq<u8> {
    sealed(key, access_fields(c))
}

pub fn access(key: &Key, c: &Claims) -> (out: Vec<u8>)
    ensures
        out@ == access_bytes(key@, *c),
{
    let (kind, b, z) = match c.client {
        Client::App { dev } => (ACCESS, dev, 0),
        Client::Page { touched } => (PAGE, 0, touched),
    };
    seal(key, Fields { kind, a: c.uid, b, x: c.epoch, y: c.exp, z })
}

/// Of account page, whatever key sealed it: no app is ever given one. Says nothing about whether it is genuine.
pub fn is_page(bytes: &[u8]) -> (b: bool)
    ensures
        forall|key: Seq<u8>, c: Claims| bytes@ == #[trigger] access_bytes(key, c) ==> b == (c.client is Page),
{
    bytes.len() > 0 && bytes[0] == PAGE
}

pub fn open_access(key: &Key, bytes: &[u8]) -> (r: Option<Claims>)
    ensures
        r is Some ==> bytes@ == access_bytes(key@, r->0),
{
    let f = open(key, bytes)?;
    let client = match f.kind {
        ACCESS if f.z == 0 => Client::App { dev: f.b },
        PAGE if f.b == 0 => Client::Page { touched: f.z },
        _ => return None,
    };
    let c = Claims { uid: f.a, epoch: f.x, exp: f.y, client };
    assert(access_fields(c) == f);
    Some(c)
}

pub closed spec fn challenge_bytes(key: Seq<u8>, nonce: u128, who: u128, issued: u64) -> Seq<u8> {
    sealed(key, Fields { kind: CHALLENGE, a: nonce, b: who, x: issued, y: 0, z: 0 })
}

/// `who`: account a new passkey is for, zero for sign-in
pub fn challenge(key: &Key, nonce: u128, who: u128, issued: u64) -> (out: Vec<u8>)
    ensures
        out@ == challenge_bytes(key@, nonce, who, issued),
{
    seal(key, Fields { kind: CHALLENGE, a: nonce, b: who, x: issued, y: 0, z: 0 })
}

/// Issue time, if this server made it for `who`.
pub fn open_challenge(key: &Key, bytes: &[u8], who: u128) -> (issued: Option<u64>)
    ensures
        issued is Some ==> exists|nonce: u128| bytes@ == #[trigger] challenge_bytes(key@, nonce, who, issued->0),
{
    match open(key, bytes) {
        Some(f) if f.kind == CHALLENGE && f.b == who && f.y == 0 && f.z == 0 => {
            proof {
                let nonce = f.a;
                assert(bytes@ == challenge_bytes(key@, nonce, who, f.x));
            }
            let issued = Some(f.x);
            assert(issued->0 == f.x);
            issued
        },
        _ => None,
    }
}

pub closed spec fn invitation_bytes(key: Seq<u8>, uid: u128, email: u128, until: u64) -> Seq<u8> {
    sealed(key, Fields { kind: INVITATION, a: uid, b: email, x: 0, y: until, z: 0 })
}

/// `email`: hash of address, which goes along in clear
pub fn invitation(key: &Key, uid: u128, email: u128, until: u64) -> (out: Vec<u8>)
    ensures
        out@ == invitation_bytes(key@, uid, email, until),
{
    seal(key, Fields { kind: INVITATION, a: uid, b: email, x: 0, y: until, z: 0 })
}

/// (account, hash of address, end)
pub fn open_invitation(key: &Key, bytes: &[u8]) -> (r: Option<(u128, u128, u64)>)
    ensures
        match r {
            Some((uid, email, until)) => bytes@ == invitation_bytes(key@, uid, email, until),
            None => true,
        },
{
    match open(key, bytes) {
        Some(f) if f.kind == INVITATION && f.x == 0 && f.z == 0 => Some((f.a, f.b, f.y)),
        _ => None,
    }
}

pub closed spec fn link_bytes(key: Seq<u8>, uid: u128, file: u128, until: u64) -> Seq<u8> {
    sealed(key, Fields { kind: LINK, a: uid, b: file, x: 0, y: until, z: 0 })
}

/// For one file: apps ask for it signed in, follow it without token.
pub fn link(key: &Key, uid: u128, file: u128, until: u64) -> (out: Vec<u8>)
    ensures
        out@ == link_bytes(key@, uid, file, until),
{
    seal(key, Fields { kind: LINK, a: uid, b: file, x: 0, y: until, z: 0 })
}

/// (user, file, end)
pub fn open_link(key: &Key, bytes: &[u8]) -> (r: Option<(u128, u128, u64)>)
    ensures
        match r {
            Some((uid, file, until)) => bytes@ == link_bytes(key@, uid, file, until),
            None => true,
        },
{
    match open(key, bytes) {
        Some(f) if f.kind == LINK && f.x == 0 && f.z == 0 => Some((f.a, f.b, f.y)),
        _ => None,
    }
}

}
