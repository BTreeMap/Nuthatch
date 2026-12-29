import { test } from "node:test";
import assert from "node:assert/strict";
import { entryOf, find, sorted, type Entry } from "./entries.ts";
import type { Item } from "./item.ts";
import type { Sealed } from "./open.ts";

const entry = (type: number, item: object | null): Entry => entryOf({ id: "1", type, favorite: false } as Sealed, item as Item | null);

test("a second line tells items of one name apart", () => {
    const lines: [number, object, string][] = [
        [1, { login: { username: "joe", uris: [{ uri: "https://shop.example" }] } }, "joe"],
        [1, { login: { uris: [{ uri: "androidapp://com.example" }, { uri: "www.shop.example/login" }] } }, "shop.example"],
        [3, { card: { brand: "Visa", number: "4111111111111234" } }, "Visa •••• 1234"],
        [3, { card: { number: "4111111111111234" } }, "•••• 1234"],
        [4, { identity: { firstName: "Ann", lastName: "Lee" } }, "Ann Lee"],
        [6, { bankAccount: { bankName: "First Bank" } }, "First Bank"],
        [2, { notes: "secret" }, "Note"],
        [99, {}, "Item"],
    ];
    for (const [type, item, line] of lines) assert.equal(entry(type, { name: "One", ...item }).sub, line);
});

test("the list is in the order that people expect, and what cannot be read comes last", () => {
    const login = (name: string, username: string) => entry(1, { name, login: { username } });
    const shuffled = [entry(1, null), login("shop 10", "a"), login("Shop 9", "b"), login("shop 9", "a"), entry(2, {}), login("Émile", "x"), login("Zoo", "x")];
    assert.deepEqual(
        sorted(shuffled).map(({ name, sub }) => `${name}, ${sub}`),
        ["Émile, x", "No name, Note", "shop 9, a", "Shop 9, b", "shop 10, a", "Zoo, x", "Not readable, Login"],
    );
});

test("search finds every word, wherever it stands and however it is written", () => {
    const all = [
        entry(1, { name: "Zürich Bank", login: { username: "joe", uris: [{ uri: "https://bank.example" }, { uri: "https://help.example" }] } }),
        entry(4, { name: "Me", identity: { firstName: "Ann", email: "ann@example.org" } }),
        entry(3, { name: "Blue card", card: { number: "4111111111111234" } }),
    ];
    const found = (query: string) => find(all, query).map(({ name }) => name);
    for (const query of ["zurich", "ZÜRICH", "joe zür", " help  bank "]) assert.deepEqual(found(query), ["Zürich Bank"], query);
    assert.deepEqual(found("ann@example"), ["Me"]);
    assert.deepEqual(found("1234"), ["Blue card"]);
    // more of a number than list shows is no way to it
    for (const query of ["41111", "zurich ann", "secret"]) assert.deepEqual(found(query), [], query);
    assert.equal(find(all, "  ").length, 3);
});
