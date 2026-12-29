// Items of every kind, folders, archive, trash, search, health, import, export.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { codeAt } from "./shop.mjs";
import { DOT, LEAKED, fillIn, held, path, unlock } from "./world.mjs";

test("a vault of December 2026", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const saved = held(await w.saved(joe));
  await joe.chooseServer();
  await joe.signIn();
  const app = await joe.window();
  // later apps may write more
  assert.partialDeepStrictEqual(held(await app.export(joe)), saved);
  const backup = await joe.backUp();
  const password = await joe.button(/^Copy password/).getAttribute("title");
  assert.partialDeepStrictEqual(held(unlock(readFileSync(backup), password)), saved);
  await app.view("My passport");
  const map = app.page.waitForEvent("download");
  await app.press(/Download map.png/);
  assert.ok(readFileSync(await (await map).path()).equals(DOT));

  // page shows all of every item, each text under its name. *: hidden until he asks
  const SHOWN = {
    "My bank": "Bank: Example Bank | Name on account: Joe Doe | Account type: savings | Account number*: 000123456 | Routing number: 000000000 | Branch number: 001 | IBAN*: GB00EXAM | SWIFT code: EXAMPLEX | PIN*: 1234 | Bank phone: 555-0101",
    "My card": "Name on card: Joe Doe | Card number*: 4111111111111111 | Brand: Visa | Expires: 4 / 2031 | Security code*: 737",
    "My identity": "Name: Mr Joe J Doe | Username: joe | Company: Example | Email: joe@example.org | Phone: 555-0100 | Address: 1 Main St, Floor 2, Desk 3, Toronto ON M5S 2E4, CA | Social security number*: 000-00-0000 | Passport number*: AA000000 | License number*: D0000",
    "My key": "Private key*: not a private key | Public key: ssh-ed25519 AAAA | Fingerprint: SHA256:test",
    "My license": "Name: Joe J Doe | License number*: D0000-00000 | Class: G | Date of birth: 2000-01-02 | Issued by: ON, CA, MTO | Issued: 2024-05-06 | Expires: 2029-05-06",
    "My mail": "Username: joe@example.org | Password*: correct horse | One-time code: 000 000 | Website: mail.example.org | Website: androidapp://org.example.mail | PIN*: 4242 | Paper mail: No | Notes: 你好, two, lines | Passkey: Mail, Joe | Until Dec 1*: battery staple",
    "My passport": "Name: Joe Doe | Passport number*: AA000000 | Type: P | Date of birth: 2000-01-02 | Place of birth: Toronto | Sex: M | Nationality: Canadian | National ID number*: 000 | Issued by: IRCC, CA | Issued: 2024-05-06 | Expires: 2034-05-06",
    "My wifi": "Notes: guest, guest",
  };
  const { page } = joe;
  await page.getByRole("link", { name: /^Vault/ }).click();
  for (const { name } of saved.items) {
    await page.locator(".row a").filter({ hasText: name }).last().click();
    await page.getByRole("heading", { name }).waitFor();
    await w.rest();
    const secrets = page.getByRole("button", { name: /^Show / });
    const hidden = await secrets.evaluateAll((all) => all.map((one) => one.ariaLabel.slice(5)));
    while (await secrets.count()) await secrets.first().click();
    const facts = await page.locator(".fact").evaluateAll((all) => all.map((one) => ["dt", "dd"].map((part) => one.querySelector(part).innerText.replaceAll("\n", ", "))));
    const seen = facts.map(([label, text]) => `${label}${hidden.includes(label) ? "*" : ""}: ${label === "One-time code" ? text.replace(/\d/g, 0) : text}`);
    assert.equal(seen.join(" | "), SHOWN[name]);
    await page.getByRole("link", { name: "Back", exact: true }).click();
  }
}));

test("a vault in daily use", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite("joe@example.org"));
  await joe.chooseServer();
  await joe.signIn();
  await joe.reads("Your vault is empty");
  const { page } = joe;

  // no tab or option for what server lacks, no tips
  await joe.reads("Health");
  assert.equal(await joe.button("Send").count(), 0);
  await joe.open("/account-security");
  await joe.reads("Unlock with biometrics");
  assert.equal(await page.getByText(/Unlock with PIN|Unlock your vault in seconds/).count(), 0);

  // hears of all that follows, and must have it each time apps are compared
  const tablet = await w.browser();
  await joe.letsIn(tablet, "joe@example.org");

  await joe.add("Login", "Shop");
  await joe.fill("Username", "joe");
  await page.locator("input[formcontrolname=password]").fill(LEAKED);
  await page.locator("input[formcontrolname=totp]").fill("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=3");
  const address = page.locator("input[formcontrolname=uri]");
  await address.fill("https://shop.example.com/login");
  await joe.press(/^Add website/);
  await address.nth(1).fill("javascript:alert(1)");
  await joe.press(/Add field/);
  await fillIn(page.getByLabel(/Field label/), "PIN");
  await joe.answer("Add");
  await page.locator("input[formcontrolname=value]").last().fill("4242");
  await joe.save("Item added");
  await joe.add("Card", "Visa");
  await joe.fill("Number", "4111111111111111");
  await joe.save("Item added");
  await joe.add("Identity", "Me");
  await joe.fill("First name", "Joe");
  await joe.save("Item added");
  await joe.add("Note", "Wifi");
  await page.locator("textarea").first().fill("guest, 你好");
  await joe.save("Item added");
  await joe.add("SSH key", "Server key");
  await joe.save("Item added");
  await joe.lists(["Me", "Server key", "Shop", "Visa", "Wifi"]);
  await w.agree();

  // premium: one-time codes
  await joe.view("Shop");
  await page.waitForFunction(() => /^\d{3} ?\d{3}$/.test(document.querySelector("#totp, input[id*=totp]")?.value ?? ""));

  // old password is kept
  await joe.press("Edit");
  await page.locator("input[formcontrolname=password]").fill("a longer one, 9 words");
  await joe.save("Item saved");
  await joe.press(/Password history/);
  await joe.reads(/Password history/);

  await joe.add("Folder", "Work");
  await joe.save("Folder saved");
  await joe.view("Shop");
  await joe.press("Edit");
  await page.locator("bit-select[formcontrolname=folderId]").click();
  await page.getByRole("option", { name: "Work" }).click();
  await joe.save("Item saved");
  await joe.reads("Work");
  await joe.renameFolder("Work", "Home");
  await joe.view("Shop");
  await joe.reads("Home");
  await w.agree();
  await joe.deleteFolder("Home");
  await w.agree();
  // item that was in it can still be edited
  await tablet.view("Shop");
  await tablet.press("Edit");
  await tablet.page.locator("textarea").first().fill("by the river");
  await tablet.save("Item saved");

  await joe.choose("Wifi", "Favorite");
  await joe.reads("Item added to favorites");
  await joe.choose("Visa", "Clone");
  // app would save form before it has filled it in
  await page.waitForFunction(() => [...document.querySelectorAll("input")].some((i) => i.value === "Visa - Clone"));
  await joe.save("Item added");
  await joe.choose("Me", "Archive");
  await joe.answer("Archive");
  await joe.reads("Item archived");
  await joe.lists(["Server key", "Shop", "Visa", "Visa - Clone", "Wifi"]);
  await w.agree();
  await joe.choose("Me", "Unarchive", "/archive");
  await joe.reads(/unarchived/);
  await joe.choose("Visa - Clone", "Delete");
  await joe.answer("Yes");
  await joe.reads("Item sent to trash");
  await w.agree();
  await joe.choose("Visa - Clone", "Restore", "/trash");
  await joe.reads("Item restored");
  await joe.choose("Visa - Clone", "Delete");
  await joe.answer("Yes");
  await joe.reads("Item sent to trash");
  await joe.choose("Visa - Clone", "Delete forever", "/trash");
  await joe.answer("Yes");
  await joe.reads("Item permanently deleted");
  await joe.lists(["Me", "Server key", "Shop", "Visa", "Wifi"]);
  await w.agree();

  await page.getByRole("searchbox").fill("wif");
  await joe.reads("Search results");
  assert.equal(await page.locator("bit-item").count(), 1);
  // extension keeps search for next time
  await page.getByRole("searchbox").fill("");
  await joe.reads("All items");

  // premium: health report finds leaked password
  const folder = "11111111-1111-4111-8111-111111111111";
  await joe.import(JSON.stringify({
    encrypted: false,
    folders: [{ id: folder, name: "Old" }],
    items: [{ type: 1, name: "Old mail", folderId: folder, login: { username: "joe", password: LEAKED } }],
  }));
  await joe.reads("A total of 1 items were imported.");
  await joe.view("Old mail");
  await joe.reads("Old");
  await joe.open("/tabs/health");
  await joe.press("Scan my vault");
  await joe.reads("1 exposed password");

  // file comes back as it was, edit right after upload keeps it
  const scan = randomBytes(3_000_000);
  writeFileSync(w.file("scan.pdf"), scan);
  await joe.attach("Shop", w.file("scan.pdf"));
  await joe.view("Shop");
  await joe.reads("2.86 MB");
  await joe.press("Edit");
  await joe.fill("Username", "joe@example.org");
  await joe.save("Item saved");
  await joe.view("Shop");
  const saved = page.waitForEvent("download");
  await joe.press(/Download scan.pdf/);
  assert.ok(readFileSync(await (await saved).path()).equals(scan), "the file is not the one that was attached");
  // second file comes and goes, first one stays
  writeFileSync(w.file("plan.txt"), "a plan");
  await joe.attach("Shop", w.file("plan.txt"));
  await w.agree();
  await tablet.view("Shop");
  const plan = tablet.page.waitForEvent("download");
  await tablet.press(/Download plan.txt/);
  assert.equal(readFileSync(await (await plan).path(), "utf8"), "a plan");
  await tablet.press("Edit");
  await tablet.page.getByText("Attachments").first().click();
  await tablet.press("Delete attachment plan.txt");
  await tablet.answer("Yes");
  await tablet.reads(/deleted/i);
  await w.agree();

  const app = await joe.window();
  const out = await app.export(joe);
  assert.deepEqual(out.items.map((i) => i.name).sort(), ["Me", "Old mail", "Server key", "Shop", "Visa", "Wifi"]);
  const shop = out.items.find((i) => i.name === "Shop");
  assert.equal(shop.login.password, "a longer one, 9 words");
  assert.equal(shop.passwordHistory[0].password, LEAKED);
  assert.deepEqual(shop.fields.map((f) => [f.name, f.value]), [["PIN", "4242"]]);
  assert.equal(out.items.find((i) => i.name === "Wifi").notes, "guest, 你好");

  // page makes same file as app, sealed with a password that it finds again
  await joe.reads("No backup yet");
  const backup = await joe.backUp();
  await joe.reads("Attachments are not included");
  assert.equal(await page.getByText("No backup yet").count(), 0);
  const shown = () => joe.button(/^Copy password/).getAttribute("title");
  const password = await shown();
  assert.deepEqual(held(unlock(readFileSync(backup), password)), held(out));
  await joe.signInToPage();
  await joe.chooseBackup("Choose backup", backup);
  assert.equal(await shown(), password);
  // page shows same vault, only reads
  await joe.signInToPage();
  const before = w.journal.length;
  // server is away for a moment, and proxy answers for it
  await page.route("**/api/ciphers", (r) => r.fulfill({ status: 502, contentType: "text/html", body: "<h1>Bad gateway</h1>" }));
  await page.getByRole("link", { name: /^Vault/ }).click();
  await joe.reads("No response");
  await page.unroute("**/api/ciphers");
  await joe.press("Try again");
  const all = joe.rows("All items");
  await all.nth(5).waitFor();
  assert.deepEqual(await all.locator("a > :first-child").allInnerTexts(), ["Me", "Old mail", "Server key", "Shop", "Visa", "Wifi"]);
  const items = page.locator(".row a");
  await joe.fill("Search", "SHOP.example");
  await items.nth(1).waitFor({ state: "detached" });
  await items.click();
  const holds = async (label, value) => assert.equal(await page.locator(".fact", { hasText: label }).locator("dd").first().innerText(), value);
  await page.getByRole("heading", { name: "Shop" }).waitFor();
  await holds("Username", "joe@example.org");
  await holds("Password", "••••••••");
  await joe.press("Show Password");
  await holds("Password", "a longer one, 9 words");
  await holds("PIN", "4242");
  // only a web address opens something
  await joe.reads("javascript:alert(1)");
  assert.deepEqual(await page.locator(".fact a").evaluateAll((all) => all.map((a) => a.href)), ["https://shop.example.com/login"]);
  // code is right each time it turns, and turns on time
  const turns = await page.locator(".fact", { hasText: "One-time code" }).locator("dd").evaluate((dd) => new Promise((done) => {
    const seen = [];
    new MutationObserver(() => seen.push([Date.now(), dd.innerText]) === 3 && done(seen)).observe(dd, { subtree: true, childList: true, characterData: true });
  }));
  assert.deepEqual(turns.map(([, text]) => text.replace(" ", "")), turns.map(([at]) => codeAt(at, "JBSWY3DPEHPK3PXP", 3)));
  assert.ok(turns.some(([at]) => at % 3000 < 300), `code turns late: ${turns}`);
  await joe.press(/^Show Until/);
  await joe.reads(LEAKED);
  const fetched = page.waitForEvent("download");
  await joe.press("Download scan.pdf");
  assert.ok(readFileSync(await (await fetched).path()).equals(scan), "the file is not the one that was attached");
  // Back leads to search as it was
  await page.clock.setSystemTime(Date.now() + 14 * 60_000);
  await page.goBack();
  await items.first().waitFor();
  assert.equal(await page.getByLabel("Search").inputValue(), "SHOP.example");
  await joe.fill("Search", "wif");
  await items.filter({ hasText: "Wifi" }).click();
  await holds("Notes", "guest, 你好");
  const asked = w.journal.slice(before).map((line) => line.replace(/^\S+ \d+ /, "")).filter((line) => !line.startsWith("GET "));
  assert.deepEqual(asked, [], "the page changed something");
  // after fifteen minutes, and after reload: passkey, then same item
  await page.clock.setSystemTime(Date.now() + 15 * 60_000);
  await joe.reads("Your session has ended");
  await joe.press("Sign in");
  await holds("Notes", "guest, 你好");
  await page.reload();
  await joe.press("Sign in");
  await holds("Notes", "guest, 你好");

  // app takes backup back, page says vault has changed since
  await app.import(readFileSync(backup, "utf8"), { password });
  await app.reads("A total of 6 items were imported.");
  await joe.signInToPage();
  await joe.reads(/^Vault changed since/);

  // app of a later release writes what nobody here can open: server keeps it, page says so
  w.later();
  await app.add("Note", "Tomorrow");
  await joe.hears("200 POST /api/ciphers", () => app.page.getByRole("button", { name: "Save", exact: true }).last().click());
  await joe.signInToPage();
  await joe.backUp();
  await joe.reads("Unreadable items are not included");
  await page.getByRole("link", { name: /^Vault/ }).click();
  await joe.reads("Not readable");
  w.expect("not one blob");
}));
