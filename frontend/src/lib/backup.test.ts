import { test } from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, createHmac, pbkdf2Sync } from "node:crypto";
import { sdk } from "../vault/sample.ts";
import * as accountKey from "./accountKey.ts";
import * as backup from "./backup.ts";
import { b64url } from "./bytes.ts";

const { PureCrypto } = sdk;
const CONTENT = '{"items":[{"name":"Größe 你好"}]}';

async function newAccount(prf = crypto.getRandomValues(new Uint8Array(32)), id = new Uint8Array(16).fill(4)) {
    const wrapped = await accountKey.create(prf, id);
    return { prf, id, key: accountKey.open(prf, wrapped.wrappedAccountKey), passkeys: [{ credentialId: b64url(id), ...wrapped }] };
}
type Account = Awaited<ReturnType<typeof newAccount>>;
const seal = ({ key, passkeys }: Account, content: string) => backup.seal(PureCrypto, key, passkeys, content);

// From Bitwarden's description, with Node's crypto.
function keysOf(file: string, password: string): Buffer[] {
    const { salt, kdfType, kdfIterations } = JSON.parse(file);
    assert.equal(kdfType, 0);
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

test("the same secrets and contents give the same salt, slot and password for ever", async (t) => {
    const random = t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => b.fill(1));
    const account = await newAccount(new Uint8Array(32).fill(3));
    random.mock.mockImplementation((b: Uint8Array) => b.fill(2));
    const { file, password } = await seal(account, '{"items":[]}');
    assert.equal(password, "3u6gwpxjtm97ugicnr5pzbc66sx7chypdictyku5ay83bmru84a6s37jf87vge43");
    const rest = JSON.parse(file);
    delete rest.encKeyValidation_DO_NOT_EDIT;
    delete rest.data;
    assert.deepEqual(rest, {
        encrypted: true,
        passwordProtected: true,
        salt: "dZvzhRpkJVtqWcIkKbipDQ==",
        kdfType: 0,
        kdfIterations: 600_000,
        nuthatch: {
            random: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            "backup v1": { BAQEBAQEBAQEBAQEBAQEBA: "1.VISELZKI5lSd2wWTN0TvLq15pKVHmv98+ZsJPJEvudtZzKxPhDvnVh5Fn8TJM1b7i/hsYzWKJ4abcC8JPR2DJkFDy9WKd+zS" },
        },
    });
});

test("a backup opens with its password, and with no other", async () => {
    const account = await newAccount();
    const [{ file, password }, next] = [await seal(account, CONTENT), await seal(account, CONTENT)];
    assert.match(password, /^[2-9a-km-np-z]{64}$/);
    assert.equal(unlock(file, password), CONTENT);
    assert.throws(() => unlock(file, next.password), /wrong password/);
    assert.ok(!file.includes("你好"));
});

test("the password of a backup is found with its account, or with a passkey that it lists", async () => {
    const [mine, other] = [await newAccount(), await newAccount()];
    const { file: contents, password } = await seal(mine, CONTENT);
    const file = backup.read(contents);
    assert.deepEqual(backup.passkeysOf(file), [mine.id]);
    const byAccount = [mine, other].map(({ key }) => backup.passwordByAccount(PureCrypto, file, key));
    assert.deepEqual(await Promise.all(byAccount), [password, null]);
    const unlisted = new Uint8Array(16);
    const byPasskey = [[mine.prf, mine.id], [other.prf, mine.id], [mine.prf, unlisted]].map(([prf, id]) => backup.passwordByPasskey(PureCrypto, file, prf, id));
    assert.deepEqual(await Promise.all(byPasskey), [password, null, null]);
});

test("no password is given for a damaged file", async () => {
    const mine = await newAccount();
    const { file } = await seal(mine, CONTENT);
    for (const damage of [{ salt: "AAAAAAAAAAAAAAAAAAAAAA==" }, { salt: "?" }, { salt: undefined }, { kdfIterations: 1 }, { kdfIterations: undefined }, { data: "2.a|b|c" }, { data: undefined }, { nuthatch: { ...JSON.parse(file).nuthatch, random: undefined } }]) {
        const damaged = backup.read(JSON.stringify({ ...JSON.parse(file), ...damage }));
        assert.equal(await backup.passwordByPasskey(PureCrypto, damaged, mine.prf, mine.id), null, JSON.stringify(damage));
    }
});

test("no password is given for contents that the account did not write, even if they were sealed with it", async () => {
    const mine = await newAccount();
    const { file, password } = await seal(mine, CONTENT);
    const key = Buffer.concat(keysOf(file, password));
    const [own, other] = [JSON.parse(file), JSON.parse((await seal(mine, CONTENT)).file)];
    const forged = JSON.stringify({ ...own, data: PureCrypto.symmetric_encrypt_string('{"items":[]}', key) });
    assert.equal(unlock(forged, password), '{"items":[]}', "an app takes it");
    for (const contents of [forged, JSON.stringify({ ...own, nuthatch: { ...own.nuthatch, random: other.nuthatch.random } })]) {
        assert.equal(await backup.passwordByAccount(PureCrypto, backup.read(contents), mine.key), null);
        assert.equal(await backup.passwordByPasskey(PureCrypto, backup.read(contents), mine.prf, mine.id), null);
    }
});

test("other contents get another password even if the random source is stuck", async (t) => {
    const account = await newAccount();
    t.mock.method(crypto, "getRandomValues", (b: Uint8Array) => b.fill(0));
    assert.notEqual((await seal(account, CONTENT)).password, (await seal(account, `${CONTENT} `)).password);
});

test("a file without slots is no backup", () => {
    const ofApp = { encrypted: true, passwordProtected: true, salt: "AAAA", kdfType: 0, kdfIterations: 600_000, encKeyValidation_DO_NOT_EDIT: "2.a|b|c", data: "2.a|b|c" };
    for (const text of ["", "null", "[]", "3", "{}", '{"nuthatch":null}', '{"nuthatch":{"backup v1":{}}}', '{"nuthatch":{"backup v1":{"?":""}}}', JSON.stringify(ofApp)]) assert.throws(() => backup.read(text), /Not a Nuthatch backup/, text);
});
