import { test } from "node:test";
import assert from "node:assert/strict";
import { b64, unb64 } from "../lib/bytes.ts";
import * as keys from "../keys.ts";
import { entryOf, find, siteOf, sorted } from "./entries.ts";
import { show, UNREADABLE } from "./item.ts";
import type { Sealed } from "./open.ts";
import { account, byMember, itemKey, opener, sdk, seal, whole } from "./sample.ts";

const login = { username: "joe", password: "s3cret", uris: [{ uri: "https://www.shop.example/login" }] };

test("an item opens to the same whichever way it was sealed", async () => {
    const sealedLogin = { username: seal("joe"), password: seal("s3cret"), uris: [{ uri: seal("https://www.shop.example/login") }] };
    const [a, b] = [await opener.open(await whole({ login, notes: "n" })), await opener.open(byMember({ login: sealedLogin, notes: seal("n") }))];
    assert.deepEqual(show(a), show(b));
    assert.equal(a.name, "Shop");
    assert.equal(a.key, null, "the key of the item stays inside");
});

test("a member that is damaged is said to be, and the rest can be read", async () => {
    const other = seal("x", unb64(sdk.PureCrypto.make_aes256_cbc_hmac_key() as string));
    const item = await opener.open(byMember({ login: { username: seal("joe"), password: other } }));
    assert.deepEqual(show(item).facts.map(({ text }) => text), ["joe", UNREADABLE]);
});

test("an item that cannot be opened at all fails by itself", async () => {
    const good = await whole({ login });
    for (const bad of [{ ...good, type: 99 }, { ...good, key: byMember({}).key }, { ...good, data: "{}" }, { ...byMember({}), key: "2.AAAA|AAAA|AAAA" }]) {
        await assert.rejects(opener.open(bad as Sealed));
    }
    assert.equal((await opener.open(good)).name, "Shop");
});

test("an attachment opens with its own key, and shows its name but no key", async () => {
    const fileKey = unb64(sdk.PureCrypto.make_aes256_cbc_hmac_key() as string);
    const sealed = byMember({ attachments: [{ id: "f", key: sdk.PureCrypto.wrap_symmetric_key(fileKey, unb64(itemKey)), fileName: seal("plan.pdf"), sizeName: "6 bytes", url: "u" }] });
    assert.deepEqual((await opener.open(sealed)).attachments, [{ id: "f", fileName: "plan.pdf", sizeName: "6 bytes" }]);
    const contents = sdk.PureCrypto.symmetric_encrypt_filedata(new TextEncoder().encode("a plan"), fileKey);
    assert.equal(new TextDecoder().decode(opener.file(sealed, "f", contents)), "a plan");
});

test("a list line keeps no password, and a card shows its last digits only", async () => {
    const sealed = await whole({ login });
    const entry = entryOf({ ...sealed, data: null }, await opener.open(sealed));
    assert.ok(!JSON.stringify(entry).includes("s3cret"));
    assert.deepEqual([entry.sub, entry.site, entry.hasPassword], ["joe", "shop.example", true]);
    const card = await whole({ type: 3, card: { brand: "Visa", number: "4111111111111234" } });
    assert.equal(entryOf(card, await opener.open(card)).sub, "Visa •••• 1234");
});

test("the list runs from A to Z, what cannot be read comes last, and a search needs no accents", () => {
    const named = (name: string) => entryOf(byMember({}), { id: name, type: 1, name });
    const list = sorted([entryOf(byMember({}), null), ...["site 10", "Zürich", "apple", "Site 9"].map(named)]);
    assert.deepEqual(list.map((e) => e.name), ["apple", "Site 9", "site 10", "Zürich", "Not readable"]);
    assert.deepEqual(find(list, "zur").map((e) => e.name), ["Zürich"]);
    assert.deepEqual(find(list, " 10  site ").map((e) => e.name), ["site 10"]);
    assert.equal(find(list, "").length, 5);
});

test("only an address on the web has a site", () => {
    assert.deepEqual(["https://www.a.example/x", "a.example", "http://10.0.0.1:81", "androidapp://com.a", "javascript:alert(1)", "javascript://a.example/%0Aalert(1)", "", "a b"].map(siteOf), ["a.example", "a.example", "10.0.0.1", undefined, undefined, undefined, undefined, undefined]);
});

test("a one-time code is that of RFC 6238", () => {
    assert.deepEqual(opener.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59_000), { code: "287082", period: 30 });
});

test("a passkey opens the vault key that was wrapped for it", () => {
    const passkeyKey = crypto.getRandomValues(new Uint8Array(64));
    const { encryptedPrivateKey, encryptedUserKey } = keys.wrapFor(sdk, passkeyKey, account.vaultKey);
    assert.equal(keys.unwrap(sdk, { EncryptedPrivateKey: encryptedPrivateKey, EncryptedUserKey: encryptedUserKey, CredentialId: "" }, passkeyKey), account.vaultKey);
    assert.ok(b64(unb64(account.vaultKey)) === account.vaultKey);
});
