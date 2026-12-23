import { test } from "node:test";
import assert from "node:assert/strict";

Object.assign(globalThis, { addEventListener: () => {}, history: { state: null } });
const { parse } = await import("./route.ts");

test("an address leads to its place, and one that means nothing leads home", () => {
    const cases: [string, object][] = [
        ["", { page: "home" }],
        ["#", { page: "home" }],
        ["#connect", { page: "connect" }],
        ["#vault", { page: "vault" }],
        ["#vault/63cf7848-5cab-8b2d-5f72-13dfa4417b3d", { page: "item", id: "63cf7848-5cab-8b2d-5f72-13dfa4417b3d" }],
        ["#vault/a/b", { page: "home" }],
        ["#vault/<script>", { page: "home" }],
        ["#invite=x.y&email=joe%2Ba%40example.org", { page: "join", invite: "x.y", email: "joe+a@example.org" }],
        ["#email=joe@example.org", { page: "home" }],
        ["#/sso?clientId=browser", { page: "sso" }],
    ];
    for (const [hash, route] of cases) assert.deepEqual(parse(hash), route, hash);
});
