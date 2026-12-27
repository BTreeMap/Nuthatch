//! What must hold of model, whatever anyone sends. `scripts/check.sh` removes rule behind each and expects proof to fail.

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
                == u->0.passkeys[by.cred].public && now - by.issued <= 600_000,
            Req::Refresh { dev, secret, .. } => u->0.devices.contains_key(dev) && match u->0.devices[dev] {
                Session::Live { device } => secret == device.secret,
                Session::Ended { .. } => false,
            },
            Req::Enter { rq, code, .. } => u->0.asks.contains_key(rq) && code == u->0.asks[rq].code
                && u->0.asks[rq].key is Some,
            _ => false,
        },
{
}

/// A token names the user and client it was given to. Only a passkey used on the account page opens a page session, and no device comes of it.
proof fn token_is_honest(u: Option<User>, r: Req, now: u64)
    ensures
        decide(u, r, now).1 is Token ==> {
            let c = decide(u, r, now).1->Token_0;
            let v = effect(u, decide(u, r, now).0)->0;
            c.uid == subject(r) && c.epoch == u->0.epoch && match c.client {
                Client::App { dev } => v.devices.contains_key(dev) && v.devices[dev] is Live,
                Client::Page { touched } => r is Login && r->by.page && touched == now && v.devices == u->0.devices,
            }
        },
{
}

/// A page session is over 15 minutes after its passkey was used, whatever was sent since.
proof fn page_session_ends(u: Option<User>, r: Req, t1: u64, s: State, op: Op, t2: u64)
    requires
        decide(u, r, t1).1 is Token,
        decide(u, r, t1).1->Token_0.client is Page,
        t2 >= t1 + 900_000,
    ensures
        step(s, Req::Authed { claims: decide(u, r, t1).1->Token_0, op }, t2).1 == Resp::Denied,
{
}

/// No request deletes an account.
proof fn accounts_stay(s: State, r: Req, now: u64, x: u128)
    ensures
        s.contains_key(x) ==> step(s, r, now).0.contains_key(x),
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

/// Passkeys and vault keys change only on the account page, within two minutes of a passkey touch.
proof fn keys_need_a_touch(u: User, r: Req, now: u64)
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0)->0;
            v.keys != u.keys || !(v.passkeys.dom() =~= u.passkeys.dom()) ==> r is Authed && r->claims.client is Page
                && now <= r->claims.client->touched + 120_000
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
                Op::RemovePasskey { cred } => {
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

/// A token from before a key rotation is refused from then on.
proof fn revoked_forever(s: State, c: Claims, rs: Seq<(Req, u64)>, op: Op, now: u64)
    requires
        s.contains_key(c.uid),
        c.epoch < s[c.uid].epoch,
    ensures
        step(run(s, rs), Req::Authed { claims: c, op }, now).1 == Resp::Denied,
{
    still_behind(s, c, rs);
}

proof fn still_behind(s: State, c: Claims, rs: Seq<(Req, u64)>)
    requires
        s.contains_key(c.uid),
        c.epoch < s[c.uid].epoch,
    ensures
        run(s, rs).contains_key(c.uid),
        c.epoch < run(s, rs)[c.uid].epoch,
    decreases rs.len(),
{
    if rs.len() > 0 {
        let (r, now) = rs.last();
        still_behind(s, c, rs.drop_last());
        let before = run(s, rs.drop_last());
        accounts_stay(before, r, now, c.uid);
        epoch_grows(before[c.uid], r, now);
    }
}

proof fn rotation_revokes(u: User, c: Claims, op: Op, now: u64)
    requires
        op is Rekey,
    ensures
        ({
            let (change, resp) = decide(Some(u), Req::Authed { claims: c, op }, now);
            let v = effect(Some(u), change)->0;
            change is Keep && (resp is Denied || resp is Conflict) || {
                &&& v.epoch == u.epoch + 1
                &&& v.asks =~= Map::<u128, Ask>::empty()
                &&& v.devices.dom() =~= u.devices.dom()
                &&& forall|dev: u128| #[trigger] v.devices.contains_key(dev) ==> v.devices[dev] is Ended
                    && v.devices[dev].secret() == u.devices[dev].secret()
            }
        }),
{
}

/// A removed passkey opens no session. Those that are open go on.
proof fn removal_is_for_sign_in(u: User, c: Claims, by: Asserted, dev: u128, device: Device, t1: u64, t2: u64)
    requires
        decide(Some(u), Req::Authed { claims: c, op: Op::RemovePasskey { cred: by.cred } }, t1).1 is Done,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Authed { claims: c, op: Op::RemovePasskey { cred: by.cred } }, t1).0);
            v->0.epoch == u.epoch && v->0.devices == u.devices && v->0.asks == u.asks && decide(
                v,
                Req::Login { by, dev, device },
                t2,
            ).1 == Resp::Denied
        }),
{
}

/// Signing a device out ends its session at once.
proof fn sign_out_holds(u: User, c: Claims, old: Claims, dev: u128, op: Op, t1: u64, t2: u64)
    requires
        old.client == (Client::App { dev }),
        decide(Some(u), Req::Authed { claims: c, op: Op::DropDevice { dev } }, t1).1 is Done,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Authed { claims: c, op: Op::DropDevice { dev } }, t1).0);
            decide(v, Req::Authed { claims: old, op }, t2).1 == Resp::Denied
        }),
{
}

/// An ended session gets nothing, whatever it sends. This holds until its device signs in again.
proof fn an_end_is_final(u: User, dev: u128, old: Claims, op: Op, uid: u128, secret: Seq<u8>, r: Req, now: u64)
    requires
        u.devices.contains_key(dev) && u.devices[dev] is Ended,
        old.client == (Client::App { dev }),
    ensures
        !live(u, old, now),
        decide(Some(u), Req::Authed { claims: old, op }, now).1 == Resp::Denied,
        !(decide(Some(u), Req::Refresh { uid, dev, secret }, now).1 is Token),
        ({
            let (change, resp) = decide(Some(u), r, now);
            let v = effect(Some(u), change);
            let signs_in = (r is Login || r is Enter) && resp is Token && resp->Token_0.client == (Client::App { dev });
            signs_in || v is Some && v->0.devices.contains_key(dev) && v->0.devices[dev] == u.devices[dev]
        }),
{
}

/// A device that was signed out, or whose vault got a new key, is told at its next renewal.
proof fn an_end_is_told(u: User, c: Claims, op: Op, uid: u128, dev: u128, t1: u64, t2: u64)
    requires
        u.devices.contains_key(dev) && u.devices[dev] is Live,
        op is DropDevice && op->DropDevice_dev == dev || op is Rekey,
        decide(Some(u), Req::Authed { claims: c, op }, t1).1 is Done || decide(
            Some(u),
            Req::Authed { claims: c, op },
            t1,
        ).1 is Rev,
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), Req::Authed { claims: c, op }, t1).0);
            let told = decide(v, Req::Refresh { uid, dev, secret: u.devices[dev].secret() }, t2).1;
            told is Ended || t2 >= LIMIT || v->0.rev >= LIMIT || v->0.epoch >= LIMIT
        }),
{
}

/// ... and nobody else is ever told so. In any history of this server, that answer has its cause: somebody signed in
/// ended the very session that asks, by signing its device out or by changing the vault key.
proof fn an_end_has_its_cause(rs: Seq<(Req, u64)>, uid: u128, dev: u128, secret: Seq<u8>, now: u64) -> (i: int)
    requires
        step(run(Map::empty(), rs), Req::Refresh { uid, dev, secret }, now).1 is Ended,
    ensures
        0 <= i < rs.len(),
        ({
            let before = run(Map::empty(), rs.take(i));
            let (r, t) = rs[i];
            &&& before.contains_key(uid) && before[uid].devices.contains_key(dev)
            &&& before[uid].devices[dev] is Live && before[uid].devices[dev].secret() == secret
            &&& r is Authed && r->claims.uid == uid && live(before[uid], r->claims, t)
            &&& r->op is DropDevice && r->op->DropDevice_dev == dev || r->op is Rekey
        }),
    decreases rs.len(),
{
    let earlier = rs.drop_last();
    let before = run(Map::empty(), earlier);
    if step(before, Req::Refresh { uid, dev, secret }, 0).1 is Ended {
        let i = an_end_has_its_cause(earlier, uid, dev, secret, 0);
        assert(earlier.take(i) =~= rs.take(i));
        i
    } else {
        assert(earlier =~= rs.take(rs.len() - 1));
        rs.len() - 1
    }
}

/// Apps also sign out when the account's epoch, which they are shown as its security stamp, changes. It changes only
/// together with the end of every session.
proof fn a_new_epoch_ends_all(u: User, r: Req, now: u64)
    ensures
        ({
            let v = effect(Some(u), decide(Some(u), r, now).0)->0;
            v.epoch != u.epoch ==> forall|dev: u128| #[trigger] v.devices.contains_key(dev) ==> v.devices[dev] is Ended
        }),
{
}

/// Two edits from one revision: the second is refused.
proof fn stale_put_refused(u: User, c: Claims, id: u128, b1: Seq<u8>, b2: Seq<u8>, base: Option<u64>, t1: u64, t2: u64)
    requires
        base is Some && b1 != b2,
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

/// A change sent twice is made once, and both answers are the same. New item's second copy may differ in its time.
proof fn sent_twice_made_once(u: User, c: Claims, id: u128, b1: Seq<u8>, b2: Seq<u8>, base: Option<u64>, t1: u64, t2: u64)
    requires
        forall|i: u128| #[trigger] u.items.contains_key(i) ==> u.items[i].rev <= u.rev,
        base is None && !u.items.contains_key(id) || b1 == b2,
        decide(Some(u), Req::Authed { claims: c, op: Op::Put { id, base, blob: b1 } }, t1).1 is Rev,
    ensures
        ({
            let first = decide(Some(u), Req::Authed { claims: c, op: Op::Put { id, base, blob: b1 } }, t1);
            let v = effect(Some(u), first.0);
            let second = decide(v, Req::Authed { claims: c, op: Op::Put { id, base, blob: b2 } }, t2);
            second.0 is Keep && (second.1 == first.1 || second.1 is Denied)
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

}
