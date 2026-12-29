import { test } from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, createHmac, pbkdf2Sync } from "node:crypto";
import { sdk } from "../vault/sample.ts";
import * as accountKey from "./accountKey.ts";
import * as backup from "./backup.ts";
import { b64url, type Bytes } from "./bytes.ts";

const { PureCrypto } = sdk;
const CONTENT = '{"items":[{"name":"Größe 你好"}]}';

const draw = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
// As page and server have it.
const entry = (prf: Bytes, id: Bytes, wrapped: accountKey.Wrapped) => ({ prf, id, key: accountKey.open(prf, wrapped.wrappedAccountKey), credentialId: b64url(id), ...wrapped });
type Passkey = ReturnType<typeof entry>;

async function newAccount(prf = draw(32), id = draw(16)): Promise<Passkey> {
    return entry(prf, id, await accountKey.create(prf, id));
}
async function addPasskey({ key }: Passkey, prf = draw(32), id = draw(16)): Promise<Passkey> {
    return entry(prf, id, await key.wrapFor(prf, id));
}

const seal = (by: Passkey, content: string, all = [by]) => backup.seal(PureCrypto, by.key, all, content);
// Password of file: found with account key, or without server.
const signedIn = (contents: string, { key }: Passkey) => backup.passwordByAccount(PureCrypto, backup.read(contents), key);
const alone = (contents: string, { prf, id }: Passkey) => backup.passwordByPasskey(PureCrypto, backup.read(contents), prf, id);
const change = (contents: string, own: object, rest: object = {}) => {
    const file = JSON.parse(contents);
    return JSON.stringify({ ...file, ...rest, nuthatch: { ...file.nuthatch, ...own } });
};

// From Bitwarden's description, with Node's crypto.
function keysOf(file: string, password: string): Buffer[] {
    const { encrypted, passwordProtected, salt, kdfType, kdfIterations } = JSON.parse(file);
    assert.deepEqual([encrypted, passwordProtected, kdfType, kdfIterations], [true, true, 0, 600_000]);
    const secret = pbkdf2Sync(password, salt, kdfIterations, 32, "sha256");
    // HKDF-Expand alone: one HMAC block
    return ["enc", "mac"].map((info) => createHmac("sha256", secret).update(info).update(Buffer.from([1])).digest());
}

function unlock(file: string, password: string): string {
    const { encKeyValidation_DO_NOT_EDIT: check, data } = JSON.parse(file);
    const [enc, mac] = keysOf(file, password);
    const open = (sealed: string) => {
        const [iv, ct, tag] = sealed.replace(/^2\./, "").split("|").map((part) => Buffer.from(part, "base64"));
        if (!createHmac("sha256", mac).update(iv).update(ct).digest().equals(tag)) throw new Error("wrong password");
        const aes = createDecipheriv("aes-256-cbc", enc, iv);
        return Buffer.concat([aes.update(ct), aes.final()]).toString();
    };
    open(check);
    return open(data);
}

// Made by another program, from docs/operations.md.
const SAVED = {
    encrypted: true,
    passwordProtected: true,
    salt: "eWplC1upHJYQfZNwRlaBwQ==",
    kdfType: 0,
    kdfIterations: 600_000,
    encKeyValidation_DO_NOT_EDIT: "2.BQUFBQUFBQUFBQUFBQUFBQ==|1r88XHKjLHKgS3NCR3S2wfxmQNyJchIxYH23C2iyB4qDQfr8hoyQjfKgkWZdZEsi|kQlo7ibUxJEc2JtxaIwc06YT/UnEcCknsifmUW5P4oA=",
    data: "2.BgYGBgYGBgYGBgYGBgYGBg==|wSltYwp3YnI06DM1xX3Ikg==|WP578NHujuHx9W6Opdl3laiLG2Wn8Igdt++3wlbIGE4=",
    nuthatch: {
        random: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        "backup v1": { BAQEBAQEBAQEBAQEBAQEBA: "1.xAzC6MthYAVv+d51MSyb5kYvJV4wqKQiwW30LhdlYGrZN20i3XkHNYw38C1im7FDRnbCC7BiQ4WW51IRzzVrR8p5TmRk79TX" },
    },
};

test("a saved backup opens for ever", async (t) => {
    t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => b.fill(1));
    const mine = await newAccount(new Uint8Array(32).fill(3), new Uint8Array(16).fill(4));
    const [file, password] = [JSON.stringify(SAVED), "qkkdc53t7fhg6e5b9qypb8iafi4x8jjrucjbeptg4fsdbe9wkspah7wyurxy863h"];
    assert.equal(await signedIn(file, mine), password);
    assert.equal(await alone(file, mine), password);
    assert.equal(unlock(file, password), '{"items":[]}');
});

test("a backup opens with its password, and with no other", async () => {
    const account = await newAccount();
    const [{ file, password }, next] = [await seal(account, CONTENT), await seal(account, CONTENT)];
    assert.match(password, /^[2-9a-km-np-z]{64}$/);
    assert.equal(unlock(file, password), CONTENT);
    assert.throws(() => unlock(file, next.password), /wrong password/);
    assert.ok(!file.includes("你好"));
});

test("every passkey of the account finds the password while signed in, and those that the backup lists without it", async () => {
    const [first, other] = [await newAccount(), await newAccount()];
    const second = await addPasskey(first);
    const { file, password } = await seal(second, CONTENT, [first, second]);
    const later = await addPasskey(second);
    assert.deepEqual(backup.passkeysOf(backup.read(file)), [first.id, second.id]);
    assert.deepEqual(await Promise.all([first, second, later, other].map((by) => signedIn(file, by))), [password, password, password, null]);
    assert.deepEqual(await Promise.all([first, second, later, { ...other, id: first.id }].map((by) => alone(file, by))), [password, password, null, null]);
});

test("a removed passkey opens the backups that list it, and no later one", async () => {
    const removed = await newAccount();
    const kept = await addPasskey(removed);
    const [old, later] = [await seal(kept, CONTENT, [removed, kept]), await seal(kept, CONTENT, [kept])];
    assert.deepEqual([await alone(old.file, removed), await alone(old.file, kept)], [old.password, old.password]);
    assert.deepEqual([await alone(later.file, removed), await alone(later.file, kept)], [null, later.password]);
    const { "backup v1": slots } = JSON.parse(old.file).nuthatch;
    assert.equal(await alone(change(later.file, { "backup v1": slots }), removed), null, "its slot holds the key of the old file");
});

test("no password is given for a damaged file", async () => {
    const mine = await newAccount();
    const { file } = await seal(mine, CONTENT);
    const damaged = [{ salt: "AAAAAAAAAAAAAAAAAAAAAA==" }, { salt: "?" }, { salt: undefined }, { kdfIterations: 1 }, { kdfIterations: undefined }, { data: "2.a|b|c" }, { data: undefined }].map((rest) => change(file, {}, rest));
    for (const contents of [...damaged, change(file, { random: "?" }), change(file, { random: undefined })]) assert.deepEqual([await signedIn(contents, mine), await alone(contents, mine)], [null, null], contents);
});

test("no password is given for contents that the account did not write, even if they were sealed with it", async () => {
    const mine = await newAccount();
    const [{ file, password }, other] = [await seal(mine, CONTENT), await seal(mine, CONTENT)];
    const forged = change(file, {}, { data: PureCrypto.symmetric_encrypt_string('{"items":[]}', Buffer.concat(keysOf(file, password))) });
    assert.equal(unlock(forged, password), '{"items":[]}', "an app takes it");
    for (const contents of [forged, change(file, { random: JSON.parse(other.file).nuthatch.random })]) assert.deepEqual([await signedIn(contents, mine), await alone(contents, mine)], [null, null]);
});

test("a removed passkey opens no later backup even if the random source is stuck", async (t) => {
    const removed = await newAccount();
    const kept = await addPasskey(removed);
    t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => b.fill(0));
    const [old, later] = [await seal(kept, CONTENT, [removed, kept]), await seal(kept, `${CONTENT} `, [kept])];
    assert.equal(await alone(change(later.file, { "backup v1": JSON.parse(old.file).nuthatch["backup v1"] }), removed), null);
    assert.notEqual(old.password, later.password);
});

test("a file without slots is no backup", () => {
    const ofApp = { encrypted: true, passwordProtected: true, salt: "AAAA", kdfType: 0, kdfIterations: 600_000, encKeyValidation_DO_NOT_EDIT: "2.a|b|c", data: "2.a|b|c" };
    for (const text of ["", "null", "[]", "3", "{}", '{"nuthatch":null}', '{"nuthatch":{"backup v1":{}}}', '{"nuthatch":{"backup v1":{"?":""}}}', JSON.stringify(ofApp)]) assert.throws(() => backup.read(text), /Not a Nuthatch backup/, text);
});
