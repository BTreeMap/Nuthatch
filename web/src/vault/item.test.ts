import { test } from "node:test";
import assert from "node:assert/strict";
import { isAbout, show, UNREADABLE, type Item, type Text } from "./item.ts";

const item = (more: object): Item => ({ id: "1", type: 1, name: "Shop", ...more });
const facts = (more: object) => show(item(more)).facts.map(({ label, text, kind }) => [label, text, kind]);

test("a login shows its members in a useful order, notes last", () => {
    const login = { totp: "JBSW", password: "p", username: "joe", uris: [{ uri: "https://a.example", uriChecksum: "c", match: 1 }, { uri: "https://b.example" }] };
    assert.deepEqual(facts({ notes: "n", login, fields: [{ name: "PIN", value: "42", type: 1 }, { name: "On", value: "true", type: 2 }, { name: "Same", type: 3, linkedId: 100 }] }), [
        ["Username", "joe", "text"],
        ["Password", "p", "secret"],
        ["One-time code", "JBSW", "code"],
        ["Website", "https://a.example", "link"],
        ["Website", "https://b.example", "link"],
        ["PIN", "42", "secret"],
        ["On", "Yes", "text"],
        ["Same", "Linked to another field", "text"],
        ["Notes", "n", "text"],
    ]);
});

test("members that belong together make one line", () => {
    assert.deepEqual(facts({ card: { expMonth: "4", expYear: "2028" }, identity: { firstName: "Ann", lastName: "Lee", address1: "1 Main St", city: "Toronto", state: "ON", postalCode: "M5S 2E4", country: "CA" } }), [
        ["Expires", "4 / 2028", "text"],
        ["Name", "Ann Lee", "text"],
        ["Address", "1 Main St\nToronto ON M5S 2E4\nCA", "text"],
    ]);
});

test("what this page does not know is shown too, hidden and by its own name", () => {
    assert.deepEqual(facts({ type: 99, wifi: { networkName: "home", keys: [{ preSharedKey: "x" }] } }), [
        ["Network name", "home", "secret"],
        ["Pre shared key", "x", "secret"],
    ]);
});

test("what is only about the item stays out, with all that it holds", () => {
    const about = { object: "cipherDetails", attachments: [{ id: "a", key: "k", fileName: "plan.pdf" }], permissions: { delete: "x" }, localData: { lastUsedDate: "d" }, revisionDate: "r" };
    assert.deepEqual(show(item(about)), { facts: [], passkeys: [], old: [] });
});

test("what could not be opened is not left out", () => {
    const shown = show(item({ login: { password: UNREADABLE }, identity: { firstName: "Ann", lastName: UNREADABLE }, passwordHistory: [{ password: UNREADABLE, lastUsedDate: "2026-01-02" }] }));
    assert.deepEqual(shown.facts.map(({ text }) => text), [UNREADABLE, UNREADABLE]);
    assert.deepEqual(shown.old, [{ text: UNREADABLE, until: "2026-01-02" }]);
});

test("a passkey says whose it is, and never shows its key", () => {
    const key = { rpId: "shop.example", rpName: "Shop", userName: "joe", keyValue: "SECRET", credentialId: "c" };
    const shown = show(item({ login: { fido2Credentials: [key] } }));
    assert.deepEqual(shown.passkeys, ["Shop, joe"]);
    assert.ok(!JSON.stringify(shown).includes("SECRET"));
});

// Items of every shape: members known or not, objects, lists, readable or not. Each text has own number.
const MEMBERS = ["login", "username", "password", "totp", "uris", "uri", "card", "number", "expYear", "identity", "firstName", "city", "fields", "name", "value", "passwordHistory", "notes", "future", "kept", "deep"];
let seed = 7;
const random = (n: number) => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return Math.floor((seed / 2 ** 32) * n);
};
let made = 0;
const text = (): Text => `<${made++}>`;
const pick = () => MEMBERS[random(MEMBERS.length)];
function shape(depth: number): unknown {
    const kind = random(depth > 3 ? 2 : 6);
    if (kind === 0) return [null, true, random(5), ""][random(4)];
    if (kind < 3) return text();
    if (kind === 3) return Array.from({ length: random(3) }, () => shape(depth + 1));
    return Object.fromEntries(Array.from({ length: random(4) }, () => [pick(), shape(depth + 1)]));
}
const collect = (value: unknown): string[] => (typeof value === "string" ? (value.match(/<\d+>/g) ?? []) : typeof value === "object" && value ? Object.values(value).flatMap(collect) : []);

test("no text of an item is lost and none is shown twice, whatever the item looks like", () => {
    for (let i = 0; i < 20_000; i++) {
        const content = Object.fromEntries(Array.from({ length: 5 }, () => [pick(), shape(0)]).filter(([name]) => !isAbout(name as string)));
        const { facts, passkeys, old } = show(item(content));
        const shown = [...facts.map((f) => (f.label.match(/<\d+>/) ? [f.label, f.text] : f.text)), ...passkeys, ...old.flatMap(({ text, until }) => [text, until])].flatMap(collect);
        assert.deepEqual(shown.sort(), collect(content).sort(), JSON.stringify(content));
    }
});
