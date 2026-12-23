import { test } from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, createHmac, pbkdf2Sync } from "node:crypto";
import { exported, gather } from "./export.ts";
import type { Item } from "./item.ts";
import { byMember, opener, sdk, seal, whole } from "./sample.ts";

const passkey = { credentialId: "c", keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: "the key", rpId: "shop.example", rpName: "Shop", userHandle: "h", userName: "joe", userDisplayName: "Joe", counter: "0", discoverable: "true", creationDate: "2026-01-02T03:04:05.123Z" };
const KINDS: Record<string, object> = {
    login: { type: 1, login: { username: "joe", password: "s3cret", totp: "JBSW", uris: [{ uri: "https://shop.example", match: 3 }], fido2Credentials: [passkey] }, fields: [{ name: "PIN", value: "4242", type: 1 }], passwordHistory: [{ password: "old", lastUsedDate: "2026-01-02T03:04:05.123Z" }], notes: "你好", favorite: true, reprompt: 1 },
    note: { type: 2, secureNote: { type: 0 }, notes: "n" },
    card: { type: 3, card: { cardholderName: "Joe", brand: "Visa", number: "4111", expMonth: "4", expYear: "2028", code: "737" } },
    identity: { type: 4, identity: { firstName: "Joe", ssn: "1", passportNumber: "2" } },
    ssh: { type: 5, sshKey: { privateKey: "priv", publicKey: "pub", fingerprint: "SHA256:x" } },
    bank: { type: 6, bankAccount: { bankName: "Bank", iban: "GB00", pin: "1234" } },
    license: { type: 7, driversLicense: { firstName: "Joe", licenseNumber: "D1" } },
    passport: { type: 8, passport: { surname: "Fang", passportNumber: "P1" } },
};

// Every text in a value.
const texts = (value: unknown): string[] => (typeof value === "string" ? [value] : value && typeof value === "object" ? Object.values(value).flatMap(texts) : []);

test("a backup holds every text of every kind of item", async () => {
    for (const [kind, content] of Object.entries(KINDS)) {
        const { text, lacking } = await gather(opener, [await whole({ name: kind, ...content })], []);
        const { items } = JSON.parse(text);
        const has = new Set(texts(items));
        assert.deepEqual([kind, ...texts(content)].filter((each) => !has.has(each)), [], kind);
        assert.deepEqual([items.length, items[0].type, lacking], [1, (content as Item).type, []]);
    }
});

test("a key's fingerprint goes by the name that apps import, whoever sealed it", () => {
    for (const name of ["fingerprint", "keyFingerprint"]) {
        const { sshKey } = exported({ id: "i", type: 5, sshKey: { privateKey: "a", [name]: "b" } }) as Record<string, unknown>;
        assert.deepEqual(sshKey, { privateKey: "a", keyFingerprint: "b" });
    }
});

test("no key and no organization goes out, and what this page does not know does", () => {
    const item = { id: "i", type: 1, name: "n", key: "k", data: "d", organizationId: "o", collectionIds: ["c"], attachments: [{ id: "f", fileName: "a", sizeName: "1" }], future: { note: "x" } };
    assert.deepEqual(exported(item), { id: "i", type: 1, name: "n", organizationId: null, collectionIds: null, future: { note: "x" } });
});

test("what cannot be read is named, and keeps nothing else out", async () => {
    const other = seal("x", crypto.getRandomValues(new Uint8Array(64)));
    const good = await whole({ name: "Good", login: { username: "joe" } });
    const { text, lacking } = await gather(opener, [{ ...good, data: "{}" }, byMember({ login: { username: seal("joe"), password: other } }), good], [{ id: "f", name: sdk.PureCrypto.symmetric_encrypt_string("Work", opener["vaultKey"]) }]);
    const { items, folders } = JSON.parse(text);
    assert.deepEqual(items.map(({ name }: Item) => name), ["Shop", "Good"]);
    assert.deepEqual(items[0].login, { username: "joe" });
    assert.deepEqual(lacking, ["Not readable", "Shop"]);
    assert.deepEqual(folders, [{ id: "f", name: "Work" }]);
});

// Written from Bitwarden's description, with Node's crypto instead of the page's.
function unlock(file: string, password: string): string {
    const { salt, kdfType, kdfIterations, encKeyValidation_DO_NOT_EDIT: check, data } = JSON.parse(file);
    assert.equal(kdfType, 0);
    const secret = pbkdf2Sync(password, salt, kdfIterations, 32, "sha256");
    // HKDF-Expand alone: one HMAC block
    const expand = (info: string) => createHmac("sha256", secret).update(info).update(Buffer.from([1])).digest();
    const [enc, mac] = [expand("enc"), expand("mac")];
    const open = (sealed: string) => {
        const [iv, ct, tag] = sealed.replace(/^2\./, "").split("|").map((part) => Buffer.from(part, "base64"));
        if (!createHmac("sha256", mac).update(iv).update(ct).digest().equals(tag)) throw new Error("wrong password");
        const aes = createDecipheriv("aes-256-cbc", enc, iv);
        return Buffer.concat([aes.update(ct), aes.final()]).toString();
    };
    open(check);
    return open(data);
}

test("the file opens with its password, and with no other", async () => {
    const file = await opener.protect("{\"a\":\"你好\"}", "correct horse 9");
    assert.equal(unlock(file, "correct horse 9"), "{\"a\":\"你好\"}");
    assert.throws(() => unlock(file, "correct horse 8"), /wrong password/);
    assert.ok(!file.includes("你好"));
});
