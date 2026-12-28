import { test } from "node:test";
import assert from "node:assert/strict";
import type { Folder } from "@bitwarden/sdk-internal";
import { unb64 } from "../lib/bytes.ts";
import { exported, gather } from "./export.ts";
import type { Item } from "./item.ts";
import { account, newKey, opener, sdk, sealed } from "./sample.ts";

const passkey = { credentialId: "c", keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: "the key", rpId: "shop.example", rpName: "Shop", userHandle: "h", userName: "joe", userDisplayName: "Joe", counter: "0", discoverable: "true", creationDate: "2026-01-02T03:04:05.123Z" };
const login = { username: "joe" };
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

const texts = (value: unknown): string[] => (typeof value === "string" ? [value] : value && typeof value === "object" ? Object.values(value).flatMap(texts) : []);

test("a backup holds every text of every kind of item", async () => {
    for (const [kind, content] of Object.entries(KINDS)) {
        const { text, unreadable } = await gather(opener, [await sealed({ name: kind, ...content })], []);
        const { items } = JSON.parse(text);
        const has = new Set(texts(items));
        assert.deepEqual([kind, ...texts(content)].filter((each) => !has.has(each)), [], kind);
        assert.deepEqual([items.length, items[0].type, unreadable], [1, (content as Item).type, 0]);
    }
});

test("a key's fingerprint goes by the name that apps import", () => {
    const { sshKey } = exported({ id: "i", type: 5, name: "n", sshKey: { privateKey: "a", fingerprint: "b" } }) as Record<string, unknown>;
    assert.deepEqual(sshKey, { privateKey: "a", keyFingerprint: "b" });
});

test("no key and no organization goes out, and what this page does not know does", () => {
    const item = { id: "i", type: 1, name: "n", key: "k", organizationId: "o", collectionIds: ["c"], attachments: [{ id: "f", fileName: "a", sizeName: "1" }], future: { note: "x" } };
    assert.deepEqual(exported(item), { id: "i", type: 1, name: "n", organizationId: null, collectionIds: null, future: { note: "x" } });
});

test("what cannot be read is counted, and keeps nothing else out", async () => {
    const good = await sealed({ name: "Good", login });
    const folder = (id: string, key: Uint8Array) => ({ id, revisionDate: new Date().toISOString(), name: sdk.PureCrypto.symmetric_encrypt_string("Work", key) }) as unknown as Folder;
    const folders = [folder(crypto.randomUUID(), unb64(account.vaultKey)), folder(crypto.randomUUID(), newKey())];
    const { text, unreadable } = await gather(opener, [{ ...good, data: null }, good], folders);
    const file = JSON.parse(text);
    assert.deepEqual([file.items.map(({ name }: Item) => name), unreadable], [["Good"], 1]);
    assert.deepEqual(file.folders, [{ id: folders[0].id, name: "Work" }, { id: folders[1].id, name: "" }]);
});
