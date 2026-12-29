// Moving in: hundreds of logins from another password manager, then an older vault, arrive whole and in place, on every device
// and on the page.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { SHOP, Visitor } from "./shop.mjs";
import { ORIGIN, held, path, unlock, until } from "./world.mjs";

const email = "joe@example.org";
const quoted = (rows) => rows.map((row) => row.map((cell) => `"${cell.replaceAll('"', '""')}"`).join()).join("\n");
/** As person knows them: without ids and dates of this vault. */
const known = ({ folders, items }) => {
  const folder = new Map(folders.map(({ id, name }) => [id, name]));
  const all = items.map(({ id, folderId, creationDate, revisionDate, ...item }) => [item.name, held({ ...item, folder: folder.get(folderId) })]);
  return Object.fromEntries(all.sort());
};

test("moving in", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite(email));
  await joe.chooseServer();
  await joe.signIn();
  const tablet = await w.browser();
  await joe.letsIn(tablet, email);

  // from Chrome, into a folder that he made for it
  await joe.add("Folder", "Chrome");
  await joe.save("Folder saved");
  const sites = Array.from({ length: 300 }, (_, i) => [`Site ${i}`, `https://site${i}.example.org/login`, `joe${i}@example.org`, `password of ${i}`, i % 50 ? "" : 'said "yes",\ntwice']);
  await joe.import(quoted([["name", "url", "username", "password", "note"], ...sites, ["Shop", `${SHOP}/login`, email, "hunter2 hunter2", ""]]), { format: "Chrome", folder: "Chrome" });
  await joe.reads("A total of 301 items were imported.");
  // one of them lets him in, on the other device
  w.shop.set(email, { password: "hunter2 hunter2" });
  const site = new Visitor(await tablet.window());
  await site.logInWithVault();
  await site.says(`Welcome, ${email}`);

  // from an older Bitwarden vault
  const folders = ["Family", "Work"].map((name, i) => ({ id: `${i + 1}1111111-1111-4111-8111-111111111111`, name }));
  const old = { encrypted: false, folders, items: [
    { type: 1, name: "Bank", folderId: folders[1].id, favorite: true, reprompt: 1, notes: "ask Zoë 🦉", login: { username: "joe", password: "new one", totp: "JBSWY3DPEHPK3PXP", uris: [{ match: 3, uri: "https://bank.example.org" }] },
      passwordHistory: [{ lastUsedDate: "2025-01-02T03:04:05.000Z", password: "old one" }], fields: [{ name: "PIN", value: "4242", type: 1 }] },
    { type: 2, name: "Alarm", folderId: folders[0].id, notes: "back door", secureNote: { type: 0 } },
    { type: 1, name: "Router", archivedDate: "2026-03-01T00:00:00.000Z", login: { username: "admin", password: "12345" } },
    { type: 3, name: "Visa", card: { brand: "Visa", cardholderName: "Joe", number: "4111111111111111", expMonth: "4", expYear: "2030", code: "123" } },
    { type: 1, name: "Forum", login: { fido2Credentials: [{ credentialId: "5f0c0c0c-0000-4000-8000-000000000000", keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: "bm90IGEga2V5", rpId: "forum.example.org",
      rpName: "Forum", userHandle: "am9l", userName: "joe", userDisplayName: "Joe", counter: "0", discoverable: "true", creationDate: "2026-02-01T10:00:00.123Z" }] } },
  ] };
  await joe.import(JSON.stringify(old));
  await joe.reads("A total of 5 items were imported.");
  await w.agree();
  await tablet.choose("Alarm", "Delete");
  await tablet.answer("Yes");
  await tablet.reads("Item sent to trash");
  const out = await tablet.export(joe);
  assert.deepEqual(out.folders.map(({ name }) => name).sort(), ["Chrome", "Family", "Work"]);
  const now = known(out);
  assert.equal(Object.keys(now).length, 305);
  for (const [name, item] of Object.entries(known(old))) if (name !== "Alarm") assert.partialDeepStrictEqual(now[name], item);
  for (const [name, uri, username, password, notes] of sites) {
    const { folder, login, notes: kept = "" } = now[name];
    assert.deepEqual([folder, login.uris[0].uri, login.username, login.password, kept], ["Chrome", uri, username, password, notes]);
  }

  // page shows the same, and makes the same file
  const { page } = joe;
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: ORIGIN });
  const backup = await joe.backUp();
  assert.deepEqual(held(unlock(readFileSync(backup), await joe.button(/^Copy password/).getAttribute("title"))), held(out));
  const openVault = () => page.getByRole("link", { name: /^Vault/ }).click();
  await openVault();
  const row = (name) => page.locator(".row").filter({ has: page.getByText(name, { exact: true }) }).last();
  // to the end of more rows than page draws at once
  await row("Site 1").waitFor();
  await page.mouse.wheel(0, 1_000_000);
  // and page's own Back leads there again
  await row("Visa").click();
  await page.getByRole("heading", { name: "Visa" }).waitFor();
  await page.getByRole("link", { name: "Back", exact: true }).click();
  await row("Visa").waitFor();
  // list has its whole height before all rows exist: true only while each is as high as page believes
  const [whole, each] = await page.locator("ul.list").last().evaluate((list) => [list.offsetHeight, list.firstElementChild.offsetHeight]);
  assert.equal(whole, 305 * each);
  await joe.fill("Search", "joe217@");
  await row("Site 217").waitFor();
  assert.equal(await page.locator(".row").count(), 1);
  await joe.press("Copy password for Site 217");
  await until(page, async () => (await navigator.clipboard.readText()) === "password of 217");
  await joe.fill("Search", "router");
  await row("Router").getByText(/^Archived/).waitFor();
  await joe.fill("Search", "alarm");
  await joe.reads("Nothing found");
  // passkey and nothing else
  await joe.fill("Search", "forum");
  await row("Forum").click();
  await joe.reads("Forum, Joe");
  await page.goBack();
  // what changes meanwhile is there when he looks again
  await tablet.view("Bank");
  await tablet.press("Edit");
  await tablet.page.getByLabel(/Item name/).fill("Bank, joint");
  await tablet.save("Item saved");
  await joe.fill("Search", "");
  // page takes what it asked for within last 3 s for new
  await page.waitForTimeout(3000);
  await page.goBack();
  await openVault();
  await joe.fill("Search", "bank");
  await row("Bank, joint").waitFor();
}));
