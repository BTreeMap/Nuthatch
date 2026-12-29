import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, hkdfSync } from "node:crypto";
import * as accountKey from "./accountKey.ts";
import { b64url, type Bytes } from "./bytes.ts";

const USE = "backup v1";
const all = (value: number, n: number): Bytes => new Uint8Array(n).fill(value);
const draw = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
const passkey = () => ({ prf: draw(32), id: draw(16) });
// As server lists it.
const listed = ({ id }: { id: Bytes }, wrapped: accountKey.Wrapped) => ({ credentialId: b64url(id), ...wrapped });
// Same key, same child.
const mark = async (key: CryptoKey) => b64url(await accountKey.child(key, "mark"));

test("the same secrets give the same wrapped keys for ever", async (t) => {
    t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => b.fill(1));
    const a = { prf: all(3, 32), id: all(4, 16) };
    const wrapped = await accountKey.create(a.prf, a.id);
    assert.deepEqual(wrapped, {
        wrappedAccountKey: "1.q6XgjTLCxnd/SoxfIRyrrIyCILpiFZP8X+EPWWV1F61Fprnng8NmyzGaICA839114c8lVmuqXI3SpMXZk+87k8wqVJS9QcFO",
        wrappedSlotKey: "1.ad/Om7qiSJdgvMLEYVpIhl1fNbpyHn1EXK33fYwihMtLH5D223ucIG7eqE+VGUw+afwXMRI60eObykZbu/Pkgb0lrBO56HYt",
    });
    const slots = await accountKey.open(a.prf, wrapped.wrappedAccountKey).slots(USE, all(2, 32), [listed(a, wrapped)]);
    assert.deepEqual(slots, { BAQEBAQEBAQEBAQEBAQEBA: "1.xAzC6MthYAVv+d51MSyb5kYvJV4wqKQiwW30LhdlYGrZN20i3XkHNYw38C1im7FDRnbCC7BiQ4WW51IRzzVrR8p5TmRk79TX" });
});

test("wrapped keys are those of HKDF and AES key wrap in OpenSSL", async (t) => {
    const child = (key: Uint8Array, name: string, data: Uint8Array = all(0, 0)) => new Uint8Array(hkdfSync("sha512", key, "", Buffer.concat([Buffer.from(`${name}\0`), data]), 64));
    const wrap = (under: Uint8Array, secret: Uint8Array) => {
        const cipher = createCipheriv("id-aes256-wrap", under.subarray(0, 32), Buffer.alloc(8, 0xa6));
        return `1.${Buffer.concat([cipher.update(secret), cipher.final()]).toString("base64")}`;
    };
    const [a, ofAccount, ofFile] = [passkey(), draw(64), draw(32)];
    t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => (b.set(ofAccount), b));
    const wrapped = await accountKey.create(a.prf, a.id);
    const [account, unlock, slot] = [child(Buffer.concat([ofAccount, a.prf]), "nuthatch account v1"), child(a.prf, "nuthatch unlock v1"), child(a.prf, "nuthatch slots v1")];
    assert.deepEqual(wrapped, { wrappedAccountKey: wrap(unlock, account), wrappedSlotKey: wrap(child(account, "slots v1", a.id), slot) });
    const slots = await accountKey.open(a.prf, wrapped.wrappedAccountKey).slots(USE, ofFile, [listed(a, wrapped)]);
    assert.deepEqual(slots, { [b64url(a.id)]: wrap(child(slot, USE), child(account, USE, ofFile)) });
});

test("each passkey opens the account key, and any of them makes slots for all", async () => {
    const [a, b, c] = [passkey(), passkey(), passkey()];
    const ofA = await accountKey.create(a.prf, a.id);
    const byA = accountKey.open(a.prf, ofA.wrappedAccountKey);
    const ofB = await byA.wrapFor(b.prf, b.id);
    const byB = accountKey.open(b.prf, ofB.wrappedAccountKey);
    const ofC = await byB.wrapFor(c.prf, c.id);
    const byC = accountKey.open(c.prf, ofC.wrappedAccountKey);
    const random = draw(32);
    const key = await mark(await byA.key(USE, random));
    assert.deepEqual([await mark(await byB.key(USE, random)), await mark(await byC.key(USE, random))], [key, key]);
    const slots = await byC.slots(USE, random, [listed(a, ofA), listed(b, ofB), listed(c, ofC)]);
    for (const { prf, id } of [a, b, c]) assert.equal(await mark(await accountKey.openSlot(prf, USE, slots[b64url(id)])), key);
});

test("a wrapped key is refused with another passkey, for another use and if it was changed", async () => {
    const [a, b] = [passkey(), passkey()];
    const ofA = await accountKey.create(a.prf, a.id);
    const byA = accountKey.open(a.prf, ofA.wrappedAccountKey);
    const ofB = await byA.wrapFor(b.prf, b.id);
    const random = draw(32);
    const slot = (await byA.slots(USE, random, [listed(a, ofA)]))[b64url(a.id)];
    const changed = `${slot.slice(0, 40)}${slot[40] === "A" ? "B" : "A"}${slot.slice(41)}`;
    for (const wrong of [
        () => accountKey.openSlot(b.prf, USE, slot),
        () => accountKey.openSlot(a.prf, "archive v1" as never, slot),
        () => accountKey.openSlot(a.prf, USE, changed),
        () => accountKey.openSlot(a.prf, USE, `2.${slot.slice(2)}`),
        () => accountKey.openSlot(a.prf, USE, ofA.wrappedAccountKey),
        () => accountKey.open(a.prf, slot).key(USE, random),
        () => accountKey.open(a.prf, ofA.wrappedSlotKey).key(USE, random),
        () => accountKey.open(a.prf, ofB.wrappedAccountKey).key(USE, random),
        () => byA.slots(USE, random, [listed(a, ofB)]),
    ])
        await assert.rejects(wrong, wrong.toString());
});

test("two accounts have two keys even if the random source is stuck", async (t) => {
    const two = [passkey(), passkey()];
    t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => b.fill(0));
    const keys = await Promise.all(two.map(async ({ prf, id }) => accountKey.open(prf, (await accountKey.create(prf, id)).wrappedAccountKey).key(USE, all(0, 32))));
    assert.notEqual(await mark(keys[0]), await mark(keys[1]));
});

test("script does not read the account key to use it", async (t) => {
    const a = passkey();
    const ofA = await accountKey.create(a.prf, a.id);
    const byA = accountKey.open(a.prf, ofA.wrappedAccountKey);
    const read = t.mock.method(crypto.subtle, "exportKey");
    await byA.key(USE, draw(32));
    await byA.slots(USE, draw(32), [listed(a, ofA)]);
    assert.equal(read.mock.callCount(), 0);
    await byA.wrapFor(a.prf, a.id);
    assert.equal(read.mock.callCount(), 1, "only to add a passkey");
});
