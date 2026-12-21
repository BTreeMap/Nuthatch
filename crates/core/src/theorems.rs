//! What must hold of the model, whatever anyone sends. `scripts/check.sh` removes the rule
//! behind each one and expects the proof to fail.

use crate::model::*;
use vstd::prelude::*;

verus! {

broadcast use {vstd::map::group_map_lemmas, vstd::set::group_set_lemmas};

pub open spec fn run(s: State, rs: Seq<(Req, u64)>) -> State
    decreases rs.len(),
{
    if rs.len() == 0 {
        s
    } else {
        step(run(s, rs.drop_last()), rs.last().0, rs.last().1).0
    }
}

pub open spec fn only(rs: Seq<(Req, u64)>, x: u128) -> Seq<(Req, u64)>
    decreases rs.len(),
{
    if rs.len() == 0 {
        rs
    } else if subject(rs.last().0) == x {
        only(rs.drop_last(), x).push(rs.last())
    } else {
        only(rs.drop_last(), x)
    }
}

/// Isolation: delete everyone else's requests from any history, and x cannot tell.
proof fn noninterference(s: State, rs: Seq<(Req, u64)>, x: u128)
    ensures
        run(s, rs).get(x) == run(s, only(rs, x)).get(x),
    decreases rs.len(),
{
    if rs.len() > 0 {
        noninterference(s, rs.drop_last(), x);
        if subject(rs.last().0) == x {
            let o = only(rs.drop_last(), x);
            assert(o.push(rs.last()).drop_last() =~= o);
        }
    }
}

proof fn answers_alike(a: State, b: State, r: Req, now: u64)
    requires
        a.get(subject(r)) == b.get(subject(r)),
    ensures
        step(a, r, now).1 == step(b, r, now).1,
{
}

/// Every token traces to a passkey, a refresh secret, or an approval.
proof fn three_doors(u: Option<User>, r: Req, now: u64)
    ensures
        decide(u, r, now).1 is Token ==> u is Some && match r {
            Req::Login { by, .. } => u->0.passkeys.contains_key(by.cred) && by.public
                == u->0.passkeys[by.cred].public && now - by.issued <= 120_000,
            Req::Refresh { dev, secret, .. } => u->0.devices.contains_key(dev) && secret
                == u->0.devices[dev].secret,
            Req::Enter { rq, code, .. } => u->0.asks.contains_key(rq) && code == u->0.asks[rq].code
                && u->0.asks[rq].key is Some,
            _ => false,
        },
{
}

/// A token names the user and device it was given to, and only a passkey makes it strong.
proof fn token_is_honest(u: Option<User>, r: Req, now: u64)
    ensures
        decide(u, r, now).1 is Token ==> {
            let c = decide(u, r, now).1->Token_0;
            c.uid == subject(r) && c.epoch == u->0.epoch && effect(u, decide(u, r, now).0)->0.devices.contains_key(
                c.dev,
            ) && (c.strong is Some ==> r is Login)
        },
{
}

/// Only a live session approves.
proof fn approval_needs_a_session(u: User, r: Req, now: u64, rq: u128)
    requires
        !(u.asks.contains_key(rq) && u.asks[rq].key is Some),
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some && v->0.asks.contains_key(rq) && v->0.asks[rq].key is Some ==> r is Authed && live(
                u,
                r->claims,
                now,
            )
        }),
{
}

/// A passkey response logs in once.
proof fn assertion_once(u: User, by: Asserted, d1: u128, v1: Device, d2: u128, v2: Device, t1: u64, t2: u64)
    requires
        decide(Some(u), Req::Login { by, dev: d1, device: v1 }, t1).1 is Token,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Login { by, dev: d1, device: v1 }, t1).0);
            decide(v, Req::Login { by, dev: d2, device: v2 }, t2).1 == Resp::Denied
        }),
{
}

/// An approval admits once.
proof fn approval_once(u: User, uid: u128, rq: u128, c: Seq<u8>, v1: Device, v2: Device, t1: u64, t2: u64)
    requires
        decide(Some(u), Req::Enter { uid, rq, code: c, device: v1 }, t1).1 is Token,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Enter { uid, rq, code: c, device: v1 }, t1).0);
            decide(v, Req::Enter { uid, rq, code: c, device: v2 }, t2).1 == Resp::Denied
        }),
{
}

/// Passkeys, vault keys and the account itself change only within two minutes of a passkey touch.
proof fn keys_need_a_touch(u: User, r: Req, now: u64)
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is None || v->0.keys != u.keys || !(v->0.passkeys.dom() =~= u.passkeys.dom()) ==> r is Authed
                && r->claims.strong is Some && now <= r->claims.strong->0 + 120_000
        }),
{
    if r is Login && good(u, r->by, now) {
        assert(u.passkeys.dom().insert(r->by.cred) =~= u.passkeys.dom());
    }
}

/// The last passkey stays.
proof fn never_locked_out(u: User, r: Req, now: u64)
    requires
        u.passkeys.dom().len() > 0,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some ==> v->0.passkeys.dom().len() > 0
        }),
{
    let (c, _) = decide(Some(u), r, now);
    let v = effect(Some(u), c);
    match r {
        Req::Login { by, .. } => {
            if good(u, by, now) {
                assert(v->0.passkeys.dom() =~= u.passkeys.dom());
            }
        },
        Req::Authed { claims, op } => {
            match op {
                Op::AddPasskey { cred, .. } => {
                    if c is One {
                        assert(v->0.passkeys.dom() =~= u.passkeys.dom().insert(cred));
                    }
                },
                Op::DropPasskey { cred } => {
                    if c is One {
                        assert(v->0.passkeys.dom() =~= u.passkeys.dom().remove(cred));
                    }
                },
                Op::Rekey { wrapped, .. } => {
                    if c is Rotate {
                        assert(v->0.passkeys.dom() =~= u.passkeys.dom());
                    }
                },
                _ => {},
            }
        },
        _ => {},
    }
}

/// An account is made by its invitation, once; nothing else makes one.
proof fn one_account_per_invitation(s: State, r: Req, now: u64, x: u128)
    ensures
        !s.contains_key(x) && step(s, r, now).0.contains_key(x) ==> r is Join && r->Join_uid == x && now
            < r->until,
        s.contains_key(x) && r is Join ==> step(s, r, now).0.get(x) == s.get(x),
{
}

proof fn epoch_grows(u: User, r: Req, now: u64)
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some ==> v->0.epoch >= u.epoch
        }),
{
}

/// A token from before a key rotation or a passkey removal is refused from then on.
proof fn revoked_forever(s: State, c: Claims, rs: Seq<(Req, u64)>, op: Op, now: u64)
    requires
        s.contains_key(c.uid),
        c.epoch < s[c.uid].epoch,
        // the account was not deleted and made again
        forall|i: int| 0 <= i < rs.len() ==> !((#[trigger] rs[i]).0 is Join),
    ensures
        step(run(s, rs), Req::Authed { claims: c, op }, now).1 == Resp::Denied,
{
    still_behind(s, c, rs);
}

proof fn still_behind(s: State, c: Claims, rs: Seq<(Req, u64)>)
    requires
        s.contains_key(c.uid),
        c.epoch < s[c.uid].epoch,
        forall|i: int| 0 <= i < rs.len() ==> !((#[trigger] rs[i]).0 is Join),
    ensures
        run(s, rs).contains_key(c.uid) ==> c.epoch < run(s, rs)[c.uid].epoch,
    decreases rs.len(),
{
    if rs.len() > 0 {
        let init = rs.drop_last();
        assert forall|i: int| 0 <= i < init.len() implies !((#[trigger] init[i]).0 is Join) by {
            assert(init[i] == rs[i]);
        }
        still_behind(s, c, init);
        let (r, now) = rs.last();
        assert(rs[rs.len() - 1] == rs.last());
        let before = run(s, init);
        if before.contains_key(c.uid) {
            epoch_grows(before[c.uid], r, now);
        }
    }
}

proof fn removal_revokes(u: User, c: Claims, op: Op, now: u64)
    requires
        op is DropPasskey || op is Rekey,
    ensures
        ({
            let (change, resp) = decide(Some(u), Req::Authed { claims: c, op }, now);
            let v = effect(Some(u), change)->0;
            change is Keep && (resp is Denied || resp is Conflict) || v.epoch == u.epoch + 1 && v.devices
                =~= Map::<u128, Device>::empty() && v.asks =~= Map::<u128, Ask>::empty()
        }),
{
}

/// Signing a device out ends its session at once.
proof fn sign_out_holds(u: User, c: Claims, old: Claims, op: Op, t1: u64, t2: u64)
    requires
        decide(Some(u), Req::Authed { claims: c, op: Op::DropDevice { dev: old.dev } }, t1).1 is Done,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Authed { claims: c, op: Op::DropDevice { dev: old.dev } }, t1).0);
            decide(v, Req::Authed { claims: old, op }, t2).1 == Resp::Denied
        }),
{
}

/// Two edits from one revision: the second is refused.
proof fn stale_put_refused(u: User, c: Claims, id: u128, b1: Seq<u8>, b2: Seq<u8>, base: Option<u64>, t1: u64, t2: u64)
    requires
        forall|i: u128| #[trigger] u.items.contains_key(i) ==> u.items[i].rev <= u.rev,
        decide(Some(u), Req::Authed { claims: c, op: Op::Put { id, base, blob: b1 } }, t1).1 is Rev,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Authed { claims: c, op: Op::Put { id, base, blob: b1 } }, t1).0);
            let second = decide(v, Req::Authed { claims: c, op: Op::Put { id, base, blob: b2 } }, t2);
            second.0 is Keep && (second.1 is Conflict || second.1 is Denied)
        }),
{
}

/// Even cut to seconds, a revision names one version of an item: a changed item is in another second.
proof fn seconds_name_versions(u: User, r: Req, now: u64, id: u128)
    requires
        forall|i: u128| #[trigger] u.items.contains_key(i) ==> u.items[i].rev <= u.rev,
        u.items.contains_key(id),
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some && v->0.items.contains_key(id) && v->0.items[id] != u.items[id] ==> v->0.items[id].rev / 1000
                > u.items[id].rev / 1000
        }),
{
}

/// ... and the account's revision stays at or above every item's, so the above always applies.
proof fn revisions_ordered(u: User, r: Req, now: u64)
    requires
        forall|i: u128| #[trigger] u.items.contains_key(i) ==> u.items[i].rev <= u.rev,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some ==> forall|i: u128| #[trigger] v->0.items.contains_key(i) ==> v->0.items[i].rev <= v->0.rev
        }),
{
}

/// A device that synced sees a new revision after every change to items.
proof fn changes_are_visible(u: User, r: Req, now: u64)
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some && v->0.items != u.items ==> v->0.rev > u.rev
        }),
{
}

/// Rotation replaces every item and every passkey's copy of the key, or nothing.
proof fn rotation_is_total(u: User, c: Claims, op: Op, now: u64)
    requires
        op is Rekey,
        decide(Some(u), Req::Authed { claims: c, op }, now).1 is Rev,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Authed { claims: c, op }, now).0)->0;
            &&& v.keys == op->Rekey_keys
            &&& v.items.dom() =~= u.items.dom()
            &&& v.passkeys.dom() =~= u.passkeys.dom()
            &&& forall|i: u128| #[trigger] v.items.contains_key(i) ==> v.items[i].blob == op->Rekey_items[i].1
            &&& forall|k: u128| #[trigger] v.passkeys.contains_key(k) ==> v.passkeys[k].wrapped
                == op->Rekey_wrapped[k] && v.passkeys[k].public == u.passkeys[k].public
        }),
{
}

/// Unanswered requests to join stay bounded, whoever sends them.
proof fn asks_bounded(u: User, r: Req, now: u64)
    requires
        u.asks.dom().len() <= 16,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0);
            v is Some ==> v->0.asks.dom().len() <= 16
        }),
{
    let (c, _) = decide(Some(u), r, now);
    if let Change::One(d) = c {
        match d {
            Delta::Ask { rq, ask, now } => {
                let kept = swept(u.asks, now);
                assert(kept.dom().subset_of(u.asks.dom()));
                vstd::set_lib::lemma_len_subset(kept.dom(), u.asks.dom());
                if u.asks.dom().len() == 16 {
                    let k = choose|k: u128| #[trigger] u.asks.contains_key(k) && dead(u.asks[k], now);
                    assert(kept.dom().subset_of(u.asks.dom().remove(k)));
                    vstd::set_lib::lemma_len_subset(kept.dom(), u.asks.dom().remove(k));
                }
            },
            Delta::Answer { rq, key } => {
                if u.asks.contains_key(rq) && key is Some {
                    assert(u.asks.dom().insert(rq) =~= u.asks.dom());
                }
            },
            _ => {},
        }
    }
}

} // verus!
