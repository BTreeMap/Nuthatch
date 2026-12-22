// Keeping things: every kind of item, folders, archive, trash, search, health, import, export.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { LEAKED, path } from "./world.mjs";

test("a vault in daily use", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite("joe@example.org"));
  await joe.chooseServer();
  await joe.signIn();
  await joe.reads("Your vault is empty");
  const { page } = joe;

  // no tab or option for what the server does not do, and no tips
  await joe.reads("Health");
  assert.equal(await joe.button("Send").count(), 0);
  await joe.open("/account-security");
  await joe.reads("Unlock with biometrics");
  assert.equal(await page.getByText(/Unlock with PIN|Unlock your vault in seconds/).count(), 0);

  // every kind of item
  await joe.add("Login", "Shop");
  await joe.fill("Username", "joe");
  await page.locator("input[formcontrolname=password]").fill(LEAKED);
  await page.locator("input[formcontrolname=totp]").fill("JBSWY3DPEHPK3PXP");
  await page.locator("input[formcontrolname=uri]").first().fill("https://shop.example.com/login");
  await joe.press(/Add field/);
  await page.getByLabel(/Field label/).fill("PIN");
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

  // premium: one-time codes
  await joe.view("Shop");
  await page.waitForFunction(() => /^\d{3} ?\d{3}$/.test(document.querySelector("#totp, input[id*=totp]")?.value ?? ""));

  // an edit keeps the old password
  await joe.press("Edit");
  await page.locator("input[formcontrolname=password]").fill("a longer one, 9 words");
  await joe.save("Item saved");
  await joe.press(/Password history/);
  await joe.reads(/Password history/);

  // folders
  await joe.add("Folder", "Work");
  await joe.save("Folder saved");
  await joe.view("Shop");
  await joe.press("Edit");
  await page.locator("bit-select[formcontrolname=folderId]").click();
  await page.getByRole("option", { name: "Work" }).click();
  await joe.save("Item saved");
  await joe.reads("Work");
  await joe.open("/folders");
  await joe.row("Work").getByRole("button").last().click();
  await page.getByLabel(/Folder name/).fill("Home");
  await joe.save("Folder saved");
  await joe.view("Shop");
  await joe.reads("Home");
  await joe.open("/folders");
  await joe.row("Home").getByRole("button").last().click();
  await joe.answer(/Delete/);
  await joe.answer("Yes");
  await joe.reads("Folder deleted");

  // favorite, clone, archive, trash
  await joe.choose("Wifi", "Favorite");
  await joe.reads("Item added to favorites");
  await joe.choose("Visa", "Clone");
  // the app would save the form before it has filled it in
  await page.waitForFunction(() => [...document.querySelectorAll("input")].some((i) => i.value === "Visa - Clone"));
  await joe.save("Item added");
  await joe.choose("Me", "Archive");
  await joe.answer("Archive");
  await joe.reads("Item archived");
  await joe.lists(["Server key", "Shop", "Visa", "Visa - Clone", "Wifi"]);
  await joe.choose("Me", "Unarchive", "/archive");
  await joe.reads(/unarchived/);
  await joe.choose("Visa - Clone", "Delete");
  await joe.answer("Yes");
  await joe.reads("Item sent to trash");
  await joe.choose("Visa - Clone", "Restore", "/trash");
  await joe.reads("Item restored");
  await joe.choose("Visa - Clone", "Delete");
  await joe.answer("Yes");
  await joe.reads("Item sent to trash");
  await joe.choose("Visa - Clone", "Delete forever", "/trash");
  await joe.answer("Yes");
  await joe.reads("Item permanently deleted");
  await joe.lists(["Me", "Server key", "Shop", "Visa", "Wifi"]);

  // search
  await page.getByRole("searchbox").fill("wif");
  await joe.reads("Search results");
  assert.equal(await page.locator("bit-item").count(), 1);
  // the extension keeps the search for next time
  await page.getByRole("searchbox").fill("");
  await joe.reads("All items");

  // import, then premium: the health report finds the leaked password
  await joe.open("/import");
  await page.locator("bit-select").last().click();
  await page.keyboard.type("Bitwarden (json)");
  await page.keyboard.press("Enter");
  const folder = "11111111-1111-4111-8111-111111111111";
  await page.locator("textarea").last().fill(JSON.stringify({
    encrypted: false,
    folders: [{ id: folder, name: "Old" }],
    items: [{ type: 1, name: "Old mail", folderId: folder, login: { username: "joe", password: LEAKED } }],
  }));
  await joe.press("Import");
  await joe.reads("A total of 1 items were imported.");
  await joe.view("Old mail");
  await joe.reads("Old");
  await joe.open("/tabs/health");
  await joe.press("Scan my vault");
  await joe.reads("1 exposed password");

  // attachments: the file comes back as it was, and an edit right after the upload keeps it
  const scan = randomBytes(3_000_000);
  writeFileSync(w.file("scan.pdf"), scan);
  await joe.view("Shop");
  await joe.press("Edit");
  await page.getByText("Attachments").first().click();
  await page.locator("input[type=file]").setInputFiles(w.file("scan.pdf"));
  await joe.press("Upload");
  await joe.reads("Attachment saved");
  // the app leaves this screen by itself
  await joe.view("Shop");
  await joe.reads("2.86 MB");
  await joe.press("Edit");
  await joe.fill("Username", "joe@example.org");
  await joe.save("Item saved");
  await joe.view("Shop");
  const saved = page.waitForEvent("download");
  await joe.press(/Download scan.pdf/);
  assert.ok(readFileSync(await (await saved).path()).equals(scan), "the file is not the one that was attached");

  // out again: the app asks for a code, which the account page shows
  const app = await joe.window();
  await app.open("/export");
  await app.press("Export");
  await app.reads("Code sent");
  await joe.signInToPage();
  await page.getByText("Verification code for exports").click();
  await page.waitForFunction(() => /^\d{6}$/.test(document.getElementById("code").textContent));
  await app.dialog().locator("input").fill(await page.locator("#code").innerText());
  const file = app.page.waitForEvent("download");
  await app.answer("Continue");
  const out = JSON.parse(readFileSync(await (await file).path()));
  assert.deepEqual(out.items.map((i) => i.name).sort(), ["Me", "Old mail", "Server key", "Shop", "Visa", "Wifi"]);
  const shop = out.items.find((i) => i.name === "Shop");
  assert.equal(shop.login.password, "a longer one, 9 words");
  assert.equal(shop.passwordHistory[0].password, LEAKED);
  assert.deepEqual(shop.fields.map((f) => [f.name, f.value]), [["PIN", "4242"]]);
  assert.equal(out.items.find((i) => i.name === "Wifi").notes, "guest, 你好");
}));
