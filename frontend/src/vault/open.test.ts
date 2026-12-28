import { test } from "node:test";
import assert from "node:assert/strict";
import { b64, unb64 } from "../lib/bytes.ts";
import * as keys from "../keys.ts";
import { entryOf, find, siteOf, sorted } from "./entries.ts";
import { filesOf, show } from "./item.ts";
import { account, keyOf, newKey, opener, sdk, sealed } from "./sample.ts";

const login = { username: "joe", password: "s3cret", uris: [{ uri: "https://www.shop.example/login" }] };

test("an item opens", async () => {
    const item = await opener.open(await sealed({ login, notes: "n" }));
    assert.equal(item.name, "Shop");
    assert.deepEqual(show(item).facts.map(({ text }) => text), ["joe", "s3cret", "https://www.shop.example/login", "n"]);
});

test("an item that cannot be opened fails by itself, and is not taken for an empty one", async () => {
    const good = await sealed({ login });
    const other = await sealed({ login });
    const later = { ...JSON.parse(good.data as string), format_version: 2 };
    for (const bad of [
        { type: 99 },
        { key: other.key },
        { data: other.data },
        { data: JSON.stringify(later) },
        { data: JSON.stringify({ format_version: 2, future: "x" }) },
        { data: "{}" },
        { data: null },
    ]) {
        await assert.rejects(opener.open({ ...good, ...bad }), JSON.stringify(bad));
    }
    assert.equal((await opener.open(good)).name, "Shop");
});

test("an attachment opens, also if its name does not", async () => {
    const item = await sealed({ login });
    const fileKey = newKey();
    const file = (id: string, nameKey: Uint8Array) => ({
        id, sizeName: "6 Bytes", size: "6", url: "u", object: "attachment",
        key: sdk.PureCrypto.wrap_symmetric_key(fileKey, keyOf(item)), fileName: sdk.PureCrypto.symmetric_encrypt_string("plan.pdf", nameKey),
    });
    const whole = { ...item, attachments: [file("a", keyOf(item)), file("b", newKey())] };
    const files = filesOf(await opener.open(whole));
    assert.deepEqual(files.map(({ id, fileName, sizeName }) => [id, fileName, sizeName]), [["a", "plan.pdf", "6 Bytes"], ["b", undefined, "6 Bytes"]]);
    const contents = sdk.PureCrypto.symmetric_encrypt_filedata(new TextEncoder().encode("a plan"), fileKey);
    for (const each of files) assert.equal(new TextDecoder().decode(opener.file(whole, each, contents)), "a plan");
});

test("a list line keeps no password, and a card shows its last digits only", async () => {
    const shop = await sealed({ login });
    const entry = entryOf(shop, await opener.open(shop));
    assert.ok(!JSON.stringify(entry).includes("s3cret"));
    assert.deepEqual([entry.sub, entry.site, entry.hasPassword], ["joe", "shop.example", true]);
    const card = await sealed({ type: 3, card: { brand: "Visa", number: "4111111111111234" } });
    assert.equal(entryOf(card, await opener.open(card)).sub, "Visa •••• 1234");
});

test("the list runs from A to Z, what cannot be read comes last, and a search needs no accents", () => {
    const some = { id: "i", type: 1, favorite: false };
    const named = (name: string) => entryOf(some, { ...some, name });
    const list = sorted([entryOf(some, null), ...["site 10", "Zürich", "apple", "Site 9"].map(named)]);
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

test("a passkey opens the vault key that was wrapped for it", async () => {
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const { encryptedPrivateKey, encryptedUserKey } = await keys.wrapFor(sdk, prf, account.vaultKey);
    assert.equal(await keys.unwrap(sdk, { EncryptedPrivateKey: encryptedPrivateKey, EncryptedUserKey: encryptedUserKey }, prf), account.vaultKey);
    assert.ok(b64(unb64(account.vaultKey)) === account.vaultKey);
});
