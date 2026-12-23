// One vault on several devices, and two people on one server.
import assert from "node:assert/strict";
import { test } from "node:test";
import { path } from "./world.mjs";

test("several devices and people", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite("joe@example.org"));
  await joe.chooseServer();
  await joe.signIn();
  await joe.add("Note", "Wifi");
  await joe.save("Item added");

  // a device without the passkey asks to join
  const laptop = await w.browser();
  await laptop.chooseServer();
  await laptop.page.locator("input[type=email]").fill("joe@example.org");
  await laptop.press("Continue");
  await laptop.press(/log in with device/i);
  // five words, of which a few have a hyphen themselves
  const phrase = async () => (await laptop.page.getByText(/^\s*\w+(-\w+){4,}\s*$/).first().innerText()).trim();
  const refused = await phrase();
  await joe.signInToPage();
  const ask = joe.page.locator("#asks li");
  await ask.filter({ hasText: refused }).getByRole("button", { name: "Deny" }).click();
  await ask.waitFor({ state: "detached" });

  // refused once, it asks again and is let in: both screens show the same words
  await laptop.press(/resend/i);
  await laptop.page.waitForFunction((old) => !document.body.innerText.includes(old), refused);
  await ask.filter({ hasText: await phrase() }).getByRole("button", { name: "Approve" }).click();
  await laptop.page.waitForURL(/#\/tabs\/vault/);
  await laptop.reads("Wifi");
  // the page that let it in lists it by itself
  await joe.page.waitForFunction(() => document.querySelectorAll("#devices li").length === 2);

  // a change on one device shows on the other by itself
  await laptop.add("Note", "Door code");
  await joe.open("/tabs/vault");
  await laptop.save("Item added");
  await joe.reads("Door code");

  // two edits of one version: the second is refused, not lost silently
  await joe.view("Wifi");
  await joe.press("Edit");
  await laptop.view("Wifi");
  await laptop.press("Edit");
  await laptop.page.getByLabel(/Item name/).fill("Wifi at home");
  await laptop.save("Item saved");
  await joe.page.getByLabel(/Item name/).fill("Wifi upstairs");
  await joe.save(/Another device changed this item/);
  w.expect("400 PUT /api/ciphers/");
  await joe.lists(["Door code", "Wifi at home"]);

  // signed out from the account page, the device loses the vault
  await joe.signInToPage();
  await joe.page.locator("#devices li").filter({ hasText: /chrome/i }).last().waitFor();
  const before = await joe.page.locator("#devices li").count();
  assert.equal(before, 2);
  await laptop.page.goto("about:blank");
  await laptop.restarts(async () => {
    await joe.page.locator("#devices li").last().getByText("Sign out").click();
    await joe.page.waitForFunction(() => document.querySelectorAll("#devices li").length === 1);
  });
  await laptop.button("Log in with passkey").waitFor();

  // someone else on the same server has a vault of their own
  const anna = await w.browser();
  await anna.provider();
  await anna.join(w.invite("anna@example.org"));
  await anna.chooseServer();
  await anna.signIn();
  await anna.reads("Your vault is empty");

  // the server goes away without warning: the vault stays readable, and all works again when it is back
  await joe.open("/tabs/vault");
  await w.kill();
  await joe.view("Door code");
  await joe.press("Edit");
  await joe.page.getByLabel(/Item name/).fill("Garage code");
  await joe.page.getByRole("button", { name: "Save", exact: true }).click();
  await joe.reads(/error/i);
  await w.boot();
  await joe.save("Item saved");
  await joe.lists(["Garage code", "Wifi at home"]);
}));
