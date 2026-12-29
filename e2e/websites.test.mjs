// Vault at work on other websites. The shop decides whether what it is given is right.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Visitor } from "./shop.mjs";
import { PHISH, path } from "./world.mjs";

test("signing in to websites", (t) => path(t, async (w) => {
  const email = "joe@example.org";
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite(email));
  await joe.chooseServer();
  await joe.signIn();

  // new login is offered for saving, changed password for updating
  const site = new Visitor(await joe.window());
  const { page } = site;
  const shop = { password: "first password 1" };
  w.shop.set(email, shop);
  await site.agrees(() => site.logIn(email, "first password 1"), /^Save/, /saved/i);
  await joe.lists(["shop.example.com"]);
  shop.password = "second password 2";
  await site.agrees(() => site.logIn(email, "second password 2"), /^Update/, /updated/i);
  await joe.view("shop.example.com");
  await joe.reads(/Password history/);

  // icon server hears hostname only
  const icon = joe.page.locator("img[src*='/icons/shop.example.com/']").first();
  await icon.waitFor();
  assert.equal(await icon.evaluate(async (img) => (await img.decode(), img.naturalWidth)), 1);
  assert.ok(w.icons.length > 0);
  for (const { url, headers } of w.icons) {
    assert.equal(url, "/shop.example.com/icon.png");
    for (const name of ["cookie", "authorization", "referer", "origin"]) assert.equal(headers[name], undefined);
  }

  // listed phishing site is not shown
  for (const end = Date.now() + 30_000; !page.url().includes("/security/phishing-warning"); ) {
    assert.ok(Date.now() < end, `not blocked: ${page.url()}`);
    await page.goto(`${PHISH}/login`).catch(() => {});
    await page.waitForTimeout(500);
  }
  await page.getByText("shop.example.net", { exact: true }).waitFor();

  // vault holds passkeys for other websites
  assert.equal(await site.passkey("register()"), "registered");

  // all of it works on another device
  const tablet = await w.browser();
  await joe.letsIn(tablet, email);
  const there = new Visitor(await tablet.window());
  await there.logInWithVault();
  await there.says(`Welcome, ${email}`);
  assert.equal(await there.passkey("signIn()"), "signed in");

  // shop starts to ask for codes
  shop.secret = "JBSWY3DPEHPK3PXP";
  await joe.view("shop.example.com");
  await joe.press("Edit");
  await joe.page.locator("input[formcontrolname=totp]").fill(shop.secret);
  await joe.save("Item saved");
  await there.logInWithVault();
  await there.says("One-time code");
  await tablet.view("shop.example.com");
  await tablet.page.waitForFunction(() => /^\d{3} ?\d{3}$/.test(document.querySelector("#totp, input[id*=totp]")?.value ?? ""));
  const code = await tablet.page.locator("#totp, input[id*=totp]").first().inputValue();
  await there.write({ code }, "Verify");
  await there.says(`Welcome, ${email}`);
}));
