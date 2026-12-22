// The vault at work on other websites.
import assert from "node:assert/strict";
import { test } from "node:test";
import { PHISH, SHOP, path } from "./world.mjs";

test("signing in to websites", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite(), "joe@example.org");
  await joe.chooseServer();
  await joe.signIn();

  /** Types a login into the shop's form and sends it. */
  const site = await joe.window();
  const { page } = site;
  const logIn = async (email, password) => {
    await page.goto(`${SHOP}/login`);
    await suggestions();
    await page.keyboard.type(email, { delay: 10 });
    await page.click("#password");
    await page.keyboard.type(password, { delay: 10 });
    // the extension reads a field 100 ms after its last key, sooner than a hand gets to the button
    await page.waitForTimeout(250);
    await page.getByRole("button", { name: "Log in" }).click();
    await page.waitForURL(`${SHOP}/welcome`);
  };
  /** Puts the cursor in the form until the extension, which starts with the page, offers something. */
  const suggestions = async () => {
    for (const end = Date.now() + 15_000; Date.now() < end; ) {
      await page.locator("#password").focus();
      await page.click("#email");
      for (let i = 0; i < 20; i++) {
        if (page.frames().some((f) => f.url().includes("menu-list"))) return;
        await page.waitForTimeout(50);
      }
    }
    assert.fail("the extension offers nothing in the form");
  };

  /**
   * Logs in by hand and agrees to what the bar on top of the page offers. The extension forgets half a login after
   * 1.5 s, and a busy machine types with such pauses, so more than once if need be.
   */
  const logInAndAgree = async (email, password, name, says) => {
    const find = () => page.frames().find((f) => f.url().includes("notification/bar"));
    for (const end = Date.now() + 45_000; !find(); ) {
      assert.ok(Date.now() < end, "the extension offers nothing after a login");
      // a late bar covers the form of the next try
      await logIn(email, password).catch((e) => assert.ok(find(), e));
      for (let i = 0; i < 100 && !find(); i++) await page.waitForTimeout(100);
    }
    const bar = find();
    // it shows before it listens
    const done = bar.getByText(says).first();
    for (const end = Date.now() + 15_000; !(await done.isVisible()); await page.waitForTimeout(300)) {
      assert.ok(Date.now() < end, `the bar does not say ${says}`);
      await bar.getByRole("button", { name }).first().click({ timeout: 1000 }).catch(() => {});
    }
    // a bar left open comes back on the next page
    await bar.getByRole("button", { name: "Close" }).first().click();
  };

  // a login typed by hand is offered for saving, and a changed password for updating
  await logInAndAgree("joe@example.org", "first password 1", /^Save/, /saved/i);
  await joe.lists(["shop.example.com"]);
  await logInAndAgree("joe@example.org", "second password 2", /^Update/, /updated/i);
  await joe.view("shop.example.com");
  await joe.reads(/Password history/);

  // the site's icon, whose server hears of nothing but the hostname
  const icon = joe.page.locator("img[src*='/icons/shop.example.com/']").first();
  await icon.waitFor();
  assert.equal(await icon.evaluate(async (img) => (await img.decode(), img.naturalWidth)), 1);
  assert.ok(w.icons.length > 0);
  for (const { url, headers } of w.icons) {
    assert.equal(url, "/shop.example.com/icon.png");
    for (const name of ["cookie", "authorization", "referer", "origin"]) assert.equal(headers[name], undefined);
  }

  // a site on the list of phishing sites is not shown
  for (const end = Date.now() + 30_000; !page.url().includes("/security/phishing-warning"); ) {
    assert.ok(Date.now() < end, `not blocked: ${page.url()}`);
    await page.goto(`${PHISH}/login`).catch(() => {});
    await page.waitForTimeout(500);
  }
  await page.getByText("shop.example.net", { exact: true }).waitFor();

  // the saved login fills the form
  await page.goto(`${SHOP}/login`);
  const { x, y, height } = await page.locator("#email").boundingBox();
  // the list shows before it listens, and only in an empty form
  const filled = async () => (await page.inputValue("#password")) === "second password 2";
  for (const end = Date.now() + 20_000; !(await filled()); ) {
    assert.ok(Date.now() < end, "the saved login does not fill the form");
    await suggestions();
    await page.waitForTimeout(500);
    await page.mouse.click(x + 60, y + height + 30);
    for (let i = 0; i < 30 && !(await filled()); i++) await page.waitForTimeout(100);
  }
  assert.equal(await page.inputValue("#email"), "joe@example.org");

  // the vault holds passkeys for other websites
  await page.goto(`${SHOP}/welcome`);
  const windows = joe.page.context();
  const pick = async (call) => {
    const asked = windows.waitForEvent("page");
    const answer = page.evaluate(call);
    // it closes under the click
    const prompt = await asked;
    await prompt.getByRole("button", { name: /Passkey Item/ }).click().catch((e) => assert.ok(prompt.isClosed(), e));
    return answer;
  };
  const made = await pick("register()");
  assert.equal(await pick("signIn()"), made);
}));
