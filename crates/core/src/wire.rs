//! Delta as stored. Proved: reading it back gives same delta.
//!
//! record = tag, count of numbers, count of strings, numbers (16 bytes), strings (length, bytes)

use crate::model;
use crate::state::{Ask, Delta, Device, Item, Passkey};
use vstd::bytes::*;
use vstd::prelude::*;
use vstd::slice::{slice_subrange, slice_to_vec};

verus! {

pub open spec fn numbers(ns: Seq<u128>) -> Seq<u8>
    decreases ns.len(),
{
    if ns.len() == 0 {
        Seq::empty()
    } else {
        spec_u128_to_le_bytes(ns[0]) + numbers(ns.skip(1))
    }
}

pub open spec fn strings(ps: Seq<Seq<u8>>) -> Seq<u8>
    decreases ps.len(),
{
    if ps.len() == 0 {
        Seq::empty()
    } else {
        spec_u64_to_le_bytes(ps[0].len() as u64) + ps[0] + strings(ps.skip(1))
    }
}

pub open spec fn frame(tag: u8, ns: Seq<u128>, ps: Seq<Seq<u8>>) -> Seq<u8> {
    seq![tag, ns.len() as u8, ps.len() as u8] + numbers(ns) + strings(ps)
}

/// tags and field order = stored format: add, never change
pub open spec fn fields(d: model::Delta) -> (u8, Seq<u128>, Seq<Seq<u8>>) {
    match d {
        model::Delta::Open { epoch, rev, profile, keys } => (1, seq![epoch as u128, rev as u128], seq![profile, keys]),
        model::Delta::Join { rev, profile, keys, cred, passkey } => (
            2,
            seq![rev as u128, cred, passkey.used as u128],
            seq![profile, keys, passkey.public, passkey.info, passkey.wrapped],
        ),
        model::Delta::Profile { rev, profile } => (3, seq![rev as u128], seq![profile]),
        model::Delta::Put { rev, id, item } => (4, seq![rev as u128, id, item.rev as u128], seq![item.blob]),
        model::Delta::Cut { rev, id } => (5, seq![rev as u128, id], seq![]),
        model::Delta::Login { dev, device, cred, used } => (
            6,
            seq![dev, cred, used as u128],
            seq![device.secret, device.info],
        ),
        model::Delta::Enter { dev, device, rq } => (7, seq![dev, rq], seq![device.secret, device.info]),
        model::Delta::DropDevice { dev } => (8, seq![dev], seq![]),
        model::Delta::AddPasskey { cred, passkey } => (
            9,
            seq![cred, passkey.used as u128],
            seq![passkey.public, passkey.info, passkey.wrapped],
        ),
        model::Delta::DropPasskey { cred } => (10, seq![cred], seq![]),
        model::Delta::Rekey { rev, keys } => (11, seq![rev as u128], seq![keys]),
        model::Delta::Rewrap { cred, wrapped } => (12, seq![cred], seq![wrapped]),
        model::Delta::Leave => (13, seq![], seq![]),
        model::Delta::Ask { rq, ask, now } => (
            14,
            seq![rq, ask.dev, ask.until as u128, now as u128],
            match ask.key {
                None => seq![ask.code, ask.info],
                Some(key) => seq![ask.code, ask.info, key],
            },
        ),
        model::Delta::Answer { rq, key } => (
            15,
            seq![rq],
            match key {
                None => seq![],
                Some(key) => seq![key],
            },
        ),
        model::Delta::Touch { cred, used } => (16, seq![cred, used as u128], seq![]),
        model::Delta::RemovePasskey { cred } => (17, seq![cred], seq![]),
    }
}

/// every length fits its field
pub open spec fn fits(d: model::Delta) -> bool {
    forall|i: int| 0 <= i < fields(d).2.len() ==> (#[trigger] fields(d).2[i]).len() <= u64::MAX
}

pub open spec fn encoded(d: model::Delta) -> Seq<u8> {
    frame(fields(d).0, fields(d).1, fields(d).2)
}

pub open spec fn encoded_all(ds: Seq<model::Delta>) -> Seq<u8>
    decreases ds.len(),
{
    if ds.len() == 0 {
        Seq::empty()
    } else {
        encoded(ds[0]) + encoded_all(ds.skip(1))
    }
}

pub proof fn encoded_append(a: Seq<model::Delta>, b: Seq<model::Delta>)
    ensures
        encoded_all(a + b) == encoded_all(a) + encoded_all(b),
    decreases a.len(),
{
    if a.len() == 0 {
        assert(a + b =~= b);
        assert(encoded_all(a) + encoded_all(b) =~= encoded_all(b));
    } else {
        encoded_append(a.skip(1), b);
        assert((a + b).skip(1) =~= a.skip(1) + b);
        assert((a + b)[0] == a[0]);
        assert(encoded_all(a + b) =~= encoded_all(a) + encoded_all(b));
    }
}

pub proof fn encoded_one(d: model::Delta)
    ensures
        encoded_all(seq![d]) == encoded(d),
{
    reveal_with_fuel(encoded_all, 2);
    assert(seq![d].skip(1) =~= Seq::empty());
    assert(encoded(d) + Seq::<u8>::empty() =~= encoded(d));
}

fn put_u64(out: &mut Vec<u8>, x: u64)
    ensures
        final(out)@ == old(out)@ + spec_u64_to_le_bytes(x),
{
    out.extend_from_slice(x.to_le_bytes().as_slice());
    assert(out@ =~= old(out)@ + spec_u64_to_le_bytes(x));
}

fn put_number(out: &mut Vec<u8>, x: u128)
    ensures
        final(out)@ == old(out)@ + spec_u128_to_le_bytes(x),
{
    out.extend_from_slice(x.to_le_bytes().as_slice());
    assert(out@ =~= old(out)@ + spec_u128_to_le_bytes(x));
}

fn put_frame(out: &mut Vec<u8>, tag: u8, ns: &[u128], ps: &[&Vec<u8>])
    requires
        ns.len() < 256,
        ps.len() < 256,
    ensures
        final(out)@ == old(out)@ + frame(tag, ns@, ps@.map_values(|p: &Vec<u8>| p@)),
        forall|i: int| 0 <= i < ps.len() ==> (#[trigger] ps@[i])@.len() <= u64::MAX,
{
    let ghost start = out@;
    let ghost texts = ps@.map_values(|p: &Vec<u8>| p@);
    // at once: in most records first text is by far the longest
    if ps.len() > 0 {
        out.reserve(ps[0].len().saturating_add(128));
    }
    out.push(tag);
    out.push(ns.len() as u8);
    out.push(ps.len() as u8);
    let ghost head = start + seq![tag, ns.len() as u8, ps.len() as u8];
    assert(out@ =~= head);
    assert(ns@.skip(0) =~= ns@);
    let mut i = 0;
    while i < ns.len()
        invariant
            i <= ns.len(),
            out@ + numbers(ns@.skip(i as int)) =~= head + numbers(ns@),
        decreases ns.len() - i,
    {
        let ghost before = out@;
        put_number(out, ns[i]);
        assert(ns@.skip(i as int).skip(1) =~= ns@.skip(i + 1));
        assert(ns@.skip(i as int)[0] == ns@[i as int]);
        assert(before + numbers(ns@.skip(i as int)) =~= out@ + numbers(ns@.skip(i + 1)));
        i += 1;
    }
    assert(ns@.skip(ns.len() as int) =~= Seq::empty());
    assert(out@ =~= head + numbers(ns@));
    let ghost middle = out@;
    assert(texts.skip(0) =~= texts);
    let mut i = 0;
    while i < ps.len()
        invariant
            i <= ps.len(),
            texts == ps@.map_values(|p: &Vec<u8>| p@),
            out@ + strings(texts.skip(i as int)) =~= middle + strings(texts),
            forall|j: int| 0 <= j < i ==> (#[trigger] ps@[j])@.len() <= u64::MAX,
        decreases ps.len() - i,
    {
        let ghost before = out@;
        let p: &Vec<u8> = ps[i];
        put_u64(out, p.len() as u64);
        out.extend_from_slice(p.as_slice());
        assert(texts.skip(i as int).skip(1) =~= texts.skip(i + 1));
        assert(texts.skip(i as int)[0] == p@);
        assert(out@ =~= before + spec_u64_to_le_bytes(p@.len() as u64) + p@);
        assert(before + strings(texts.skip(i as int)) =~= out@ + strings(texts.skip(i + 1)));
        i += 1;
    }
    assert(texts.skip(ps.len() as int) =~= Seq::empty());
    assert(out@ =~= start + frame(tag, ns@, texts));
}

pub fn put(out: &mut Vec<u8>, d: &Delta)
    ensures
        final(out)@ == old(out)@ + encoded(d@),
        fits(d@),
{
    let no = Vec::new();
    let no = &no;
    // unused places are zero and `no`
    let (tag, nn, ns, np, ps): (u8, usize, [u128; 4], usize, [&Vec<u8>; 5]) = match d {
        Delta::Open { epoch, rev, profile, keys } => (
            1,
            2,
            [*epoch as u128, *rev as u128, 0, 0],
            2,
            [profile, keys, no, no, no],
        ),
        Delta::Join { rev, profile, keys, cred, passkey } => (
            2,
            3,
            [*rev as u128, *cred, passkey.used as u128, 0],
            5,
            [profile, keys, &passkey.public, &passkey.info, &passkey.wrapped],
        ),
        Delta::Profile { rev, profile } => (3, 1, [*rev as u128, 0, 0, 0], 1, [profile, no, no, no, no]),
        Delta::Put { rev, id, item } => (
            4,
            3,
            [*rev as u128, *id, item.rev as u128, 0],
            1,
            [&item.blob, no, no, no, no],
        ),
        Delta::Cut { rev, id } => (5, 2, [*rev as u128, *id, 0, 0], 0, [no, no, no, no, no]),
        Delta::Login { dev, device, cred, used } => (
            6,
            3,
            [*dev, *cred, *used as u128, 0],
            2,
            [&device.secret, &device.info, no, no, no],
        ),
        Delta::Enter { dev, device, rq } => (
            7,
            2,
            [*dev, *rq, 0, 0],
            2,
            [&device.secret, &device.info, no, no, no],
        ),
        Delta::DropDevice { dev } => (8, 1, [*dev, 0, 0, 0], 0, [no, no, no, no, no]),
        Delta::AddPasskey { cred, passkey } => (
            9,
            2,
            [*cred, passkey.used as u128, 0, 0],
            3,
            [&passkey.public, &passkey.info, &passkey.wrapped, no, no],
        ),
        Delta::DropPasskey { cred } => (10, 1, [*cred, 0, 0, 0], 0, [no, no, no, no, no]),
        Delta::Rekey { rev, keys } => (11, 1, [*rev as u128, 0, 0, 0], 1, [keys, no, no, no, no]),
        Delta::Rewrap { cred, wrapped } => (12, 1, [*cred, 0, 0, 0], 1, [wrapped, no, no, no, no]),
        Delta::Leave => (13, 0, [0, 0, 0, 0], 0, [no, no, no, no, no]),
        Delta::Ask { rq, ask, now } => {
            let ns = [*rq, ask.dev, ask.until as u128, *now as u128];
            match &ask.key {
                None => (14, 4, ns, 2, [&ask.code, &ask.info, no, no, no]),
                Some(key) => (14, 4, ns, 3, [&ask.code, &ask.info, key, no, no]),
            }
        },
        Delta::Answer { rq, key: None } => (15, 1, [*rq, 0, 0, 0], 0, [no, no, no, no, no]),
        Delta::Answer { rq, key: Some(key) } => (15, 1, [*rq, 0, 0, 0], 1, [key, no, no, no, no]),
        Delta::Touch { cred, used } => (16, 2, [*cred, *used as u128, 0, 0], 0, [no, no, no, no, no]),
        Delta::RemovePasskey { cred } => (17, 1, [*cred, 0, 0, 0], 0, [no, no, no, no, no]),
    };
    let ns = slice_subrange(ns.as_slice(), 0, nn);
    let ps = slice_subrange(ps.as_slice(), 0, np);
    proof {
        let want = fields(d@);
        assert(ns@ =~= want.1);
        assert(ps@.map_values(|p: &Vec<u8>| p@) =~= want.2);
    }
    put_frame(out, tag, ns, ps);
    proof {
        let want = fields(d@).2;
        assert forall|i: int| 0 <= i < want.len() implies (#[trigger] want[i]).len() <= u64::MAX by {
            assert(want[i] == ps@[i]@);
        }
    }
}

struct Frame {
    tag: u8,
    ns: Vec<u128>,
    ps: Vec<Vec<u8>>,
    next: usize,
}

spec fn texts(ps: Seq<Vec<u8>>) -> Seq<Seq<u8>> {
    ps.map_values(|p: Vec<u8>| p@)
}

/// What was written at `pos` (`want`) is read back. Other bytes give none or something else, never a crash.
#[verifier::loop_isolation(false)]
fn get_frame(buf: &[u8], pos: usize, Ghost(want): Ghost<(u8, Seq<u128>, Seq<Seq<u8>>)>, Ghost(rest): Ghost<Seq<u8>>) -> (got:
    Option<Frame>)
    requires
        pos <= buf.len(),
    ensures
        got is Some ==> pos < got->0.next <= buf.len(),
        ({
            &&& buf@.skip(pos as int) == frame(want.0, want.1, want.2) + rest
            &&& want.1.len() < 256
            &&& want.2.len() < 256
            &&& forall|i: int| 0 <= i < want.2.len() ==> (#[trigger] want.2[i]).len() <= u64::MAX
        }) ==> {
            &&& got is Some
            &&& got->0.tag == want.0
            &&& got->0.ns@ == want.1
            &&& texts(got->0.ps@) =~= want.2
            &&& buf@.skip(got->0.next as int) == rest
        },
{
    let ghost holds = buf@.skip(pos as int) == frame(want.0, want.1, want.2) + rest && want.1.len() < 256
        && want.2.len() < 256 && forall|i: int| 0 <= i < want.2.len() ==> (#[trigger] want.2[i]).len() <= u64::MAX;
    proof {
        lemma_auto_spec_u64_to_from_le_bytes();
        lemma_auto_spec_u128_to_from_le_bytes();
    }
    if buf.len() - pos < 3 {
        assert(holds ==> buf@.skip(pos as int).len() >= 3);
        return None;
    }
    let (tag, nn, np) = (buf[pos], buf[pos + 1] as usize, buf[pos + 2] as usize);
    let mut at = pos + 3;
    proof {
        let all = buf@.skip(pos as int);
        assert(all[0] == tag && all[1] == nn as u8 && all[2] == np as u8);
        if holds {
            let f = frame(want.0, want.1, want.2) + rest;
            assert(f[0] == want.0 && f[1] == want.1.len() as u8 && f[2] == want.2.len() as u8);
            assert(buf@.skip(at as int) =~= f.skip(3));
            assert(f.skip(3) =~= numbers(want.1) + (strings(want.2) + rest));
            assert(want.1.skip(0) =~= want.1);
        }
    }
    let mut ns: Vec<u128> = Vec::with_capacity(nn);
    let ghost after = strings(want.2) + rest;
    let mut i = 0;
    while i < nn
        invariant
            i <= nn,
            pos < at <= buf.len(),
            ns.len() == i,
            forall|x: u128| (#[trigger] spec_u128_to_le_bytes(x)).len() == 16 && spec_u128_from_le_bytes(
                spec_u128_to_le_bytes(x),
            ) == x,
            holds ==> nn == want.1.len() && ns@ =~= want.1.take(i as int) && buf@.skip(at as int) =~= numbers(
                want.1.skip(i as int),
            ) + after,
        decreases nn - i,
    {
        let ghost left = want.1.skip(i as int);
        proof {
            if holds {
                assert(left[0] == want.1[i as int]);
                assert(left.skip(1) =~= want.1.skip(i + 1));
                assert(buf@.skip(at as int).len() >= 16);
            }
        }
        if buf.len() - at < 16 {
            return None;
        }
        let x = u128_from_le_bytes(slice_subrange(buf, at, at + 16));
        proof {
            if holds {
                assert(buf@.subrange(at as int, at + 16) =~= buf@.skip(at as int).take(16));
                assert(buf@.skip(at as int).take(16) =~= spec_u128_to_le_bytes(left[0]));
                assert(buf@.skip(at + 16) =~= buf@.skip(at as int).skip(16));
                assert(want.1.take(i + 1) =~= want.1.take(i as int).push(want.1[i as int]));
            }
        }
        ns.push(x);
        at += 16;
        i += 1;
    }
    proof {
        if holds {
            assert(want.1.skip(nn as int) =~= Seq::empty());
            assert(want.1.take(nn as int) =~= want.1);
            assert(buf@.skip(at as int) =~= strings(want.2) + rest);
            assert(want.2.skip(0) =~= want.2);
        }
    }
    let mut ps: Vec<Vec<u8>> = Vec::with_capacity(np);
    let mut i = 0;
    while i < np
        invariant
            i <= np,
            pos < at <= buf.len(),
            ps.len() == i,
            forall|x: u64| (#[trigger] spec_u64_to_le_bytes(x)).len() == 8 && spec_u64_from_le_bytes(
                spec_u64_to_le_bytes(x),
            ) == x,
            holds ==> {
                &&& np == want.2.len()
                &&& forall|i: int| 0 <= i < want.2.len() ==> (#[trigger] want.2[i]).len() <= u64::MAX
                &&& texts(ps@) =~= want.2.take(i as int)
                &&& buf@.skip(at as int) =~= strings(want.2.skip(i as int)) + rest
            },
        decreases np - i,
    {
        let ghost left = want.2.skip(i as int);
        let ghost here = buf@.skip(at as int);
        proof {
            if holds {
                assert(left[0] == want.2[i as int]);
                assert(left.skip(1) =~= want.2.skip(i + 1));
                assert(here =~= spec_u64_to_le_bytes(left[0].len() as u64) + (left[0] + strings(left.skip(1)) + rest));
                assert(here.len() >= 8 + left[0].len());
            }
        }
        if buf.len() - at < 8 {
            return None;
        }
        let n = u64_from_le_bytes(slice_subrange(buf, at, at + 8));
        proof {
            if holds {
                assert(buf@.subrange(at as int, at + 8) =~= here.take(8));
                assert(here.take(8) =~= spec_u64_to_le_bytes(left[0].len() as u64));
                assert(n == left[0].len());
            }
        }
        if n > (buf.len() - at - 8) as u64 {
            return None;
        }
        let n = n as usize;
        let p = slice_to_vec(slice_subrange(buf, at + 8, at + 8 + n));
        proof {
            if holds {
                assert(p@ =~= here.subrange(8, 8 + n));
                assert(here.subrange(8, 8 + n) =~= left[0]);
                assert(buf@.skip(at + 8 + n) =~= here.skip(8 + n));
                assert(want.2.take(i + 1) =~= want.2.take(i as int).push(want.2[i as int]));
                assert(texts(ps@.push(p)) =~= texts(ps@).push(p@));
            }
        }
        ps.push(p);
        at += 8 + n;
        i += 1;
    }
    proof {
        if holds {
            assert(want.2.skip(np as int) =~= Seq::empty());
            assert(want.2.take(np as int) =~= want.2);
        }
    }
    Some(Frame { tag, ns, ps, next: at })
}

/// (record, where next begins). `want`, `rest`: what was written there, if anything.
pub fn get(buf: &[u8], pos: usize, Ghost(want): Ghost<model::Delta>, Ghost(rest): Ghost<Seq<u8>>) -> (got: Option<
    (Delta, usize),
>)
    requires
        pos <= buf.len(),
    ensures
        got is Some ==> pos < (got->0).1 <= buf.len(),
        fits(want) && buf@.skip(pos as int) == encoded(want) + rest ==> got is Some && (got->0).0@ == want && buf@.skip(
            (got->0).1 as int,
        ) == rest,
{
    let ghost f = fields(want);
    let ghost holds = fits(want) && buf@.skip(pos as int) == encoded(want) + rest;
    let mut frame = match get_frame(buf, pos, Ghost(f), Ghost(rest)) {
        Some(frame) => frame,
        None => return None,
    };
    let ghost all = texts(frame.ps@);
    let next = frame.next;
    let ns = frame.ns;
    // strings come off the end
    let mut ps = frame.ps;
    let (p4, p3, p2, p1, p0);
    let np = ps.len();
    if np > 5 {
        return None;
    }
    p4 = if np > 4 { ps.pop() } else { None };
    p3 = if np > 3 { ps.pop() } else { None };
    p2 = if np > 2 { ps.pop() } else { None };
    p1 = if np > 1 { ps.pop() } else { None };
    p0 = if np > 0 { ps.pop() } else { None };
    proof {
        assert(np > 0 ==> p0 is Some && p0->0@ == all[0]);
        assert(np > 1 ==> p1 is Some && p1->0@ == all[1]);
        assert(np > 2 ==> p2 is Some && p2->0@ == all[2]);
        assert(np > 3 ==> p3 is Some && p3->0@ == all[3]);
        assert(np > 4 ==> p4 is Some && p4->0@ == all[4]);
    }
    let n = |i: usize| -> (x: u128)
        ensures
            i < ns.len() ==> x == ns@[i as int],
        { if i < ns.len() { ns[i] } else { 0 } };
    let (a, b, c, e) = (n(0), n(1), n(2), n(3));
    let d = match (frame.tag, p0, p1, p2, p3, p4) {
        (1, Some(profile), Some(keys), None, None, None) => Delta::Open { epoch: a as u64, rev: b as u64, profile, keys },
        (2, Some(profile), Some(keys), Some(public), Some(info), Some(wrapped)) => Delta::Join {
            rev: a as u64,
            profile,
            keys,
            cred: b,
            passkey: Passkey { used: c as u64, public, info, wrapped },
        },
        (3, Some(profile), None, None, None, None) => Delta::Profile { rev: a as u64, profile },
        (4, Some(blob), None, None, None, None) => Delta::Put {
            rev: a as u64,
            id: b,
            item: Item { rev: c as u64, blob },
        },
        (5, None, None, None, None, None) => Delta::Cut { rev: a as u64, id: b },
        (6, Some(secret), Some(info), None, None, None) => Delta::Login {
            dev: a,
            device: Device { secret, info },
            cred: b,
            used: c as u64,
        },
        (7, Some(secret), Some(info), None, None, None) => Delta::Enter {
            dev: a,
            device: Device { secret, info },
            rq: b,
        },
        (8, None, None, None, None, None) => Delta::DropDevice { dev: a },
        (9, Some(public), Some(info), Some(wrapped), None, None) => Delta::AddPasskey {
            cred: a,
            passkey: Passkey { used: b as u64, public, info, wrapped },
        },
        (10, None, None, None, None, None) => Delta::DropPasskey { cred: a },
        (11, Some(keys), None, None, None, None) => Delta::Rekey { rev: a as u64, keys },
        (12, Some(wrapped), None, None, None, None) => Delta::Rewrap { cred: a, wrapped },
        (13, None, None, None, None, None) => Delta::Leave,
        (14, Some(code), Some(info), key, None, None) => Delta::Ask {
            rq: a,
            ask: Ask { dev: b, code, until: c as u64, info, key },
            now: e as u64,
        },
        (15, key, None, None, None, None) => Delta::Answer { rq: a, key },
        (16, None, None, None, None, None) => Delta::Touch { cred: a, used: b as u64 },
        (17, None, None, None, None, None) => Delta::RemovePasskey { cred: a },
        _ => return None,
    };
    Some((d, next))
}

}
