// One vault on several devices, two people on one server.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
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

  const laptop = await w.browser();
  await laptop.chooseServer();
  await laptop.asksToEnter("joe@example.org");
  const refused = await laptop.phrase();
  await joe.signInToPage();
  const ask = joe.waiting();
  await ask.filter({ hasText: refused }).getByRole("button", { name: "Deny" }).click();
  await ask.waitFor({ state: "detached" });

  // refused once, asks again: both screens show same words
  await laptop.press(/resend/i);
  await laptop.page.waitForFunction((old) => !document.body.innerText.includes(old), refused);
  const approved = ask.filter({ hasText: await laptop.phrase() }).getByRole("button", { name: "Approve" });
  await laptop.settles(() => approved.click());
  await laptop.reads("Wifi");
  // without reload
  await joe.rows("Devices").nth(1).waitFor();

  // change on one shows on other
  await laptop.add("Note", "Door code");
  await joe.open("/tabs/vault");
  await laptop.save("Item added");
  await joe.reads("Door code");

  // connection drops before answer: Chrome sends again by itself, and that is not a second item, nor an edit too late
  w.lose(/^POST \/api\/ciphers/);
  await laptop.add("Note", "Bike");
  await laptop.save("Item added");
  await laptop.view("Bike");
  await laptop.press("Edit");
  await laptop.page.getByLabel(/Item name/).fill("Bike lock");
  w.lose(/^PUT \/api\/ciphers/);
  await laptop.save("Item saved");
  assert.equal(w.journal.filter((line) => line.includes("200 PUT /api/ciphers/")).length, 2, "it was sent twice");
  // app takes a refusal of what it sends again for a failure, and deletes file
  const receipt = randomBytes(300_000);
  writeFileSync(w.file("receipt.pdf"), receipt);
  w.lose(/^POST .*\/attachment\/(?!v2)/);
  await laptop.attach("Bike lock", w.file("receipt.pdf"));
  await joe.view("Bike lock");
  const saved = joe.page.waitForEvent("download");
  await joe.press(/Download receipt.pdf/);
  assert.ok(readFileSync(await (await saved).path()).equals(receipt), "the file is not the one that was attached");
  await joe.lists(["Bike lock", "Door code", "Wifi"]);

  // two edits of one version: second is refused, not lost silently
  await joe.view("Wifi");
  await joe.press("Edit");
  await laptop.view("Wifi");
  await laptop.press("Edit");
  await laptop.page.getByLabel(/Item name/).fill("Wifi at home");
  await laptop.save("Item saved");
  await joe.page.getByLabel(/Item name/).fill("Wifi upstairs");
  await joe.save(/changed since you opened it/);
  w.expect("400 PUT /api/ciphers/");
  await joe.lists(["Bike lock", "Door code", "Wifi at home"]);

  // signed out from account page, device loses vault
  await joe.signInToPage();
  await joe.rows("Devices").nth(1).waitFor();
  assert.equal(await joe.rows("Devices").count(), 2);
  await laptop.page.goto("about:blank");
  await laptop.restarts(async () => {
    await joe.rows("Devices").last().getByRole("button", { name: /Sign out/ }).click();
    await joe.rows("Devices").nth(1).waitFor({ state: "detached" });
  });
  await laptop.button("Log in with passkey").waitFor();

  // asleep while it is signed out: loses vault when it is back
  await laptop.asksToEnter("joe@example.org");
  await laptop.settles(() => joe.waiting().getByRole("button", { name: "Approve" }).click());
  await laptop.reads("Wifi at home");
  await joe.rows("Devices").nth(1).waitFor();
  await laptop.sleeps();
  await joe.rows("Devices").last().getByRole("button", { name: /Sign out/ }).click();
  await joe.rows("Devices").nth(1).waitFor({ state: "detached" });
  await laptop.restarts(async () => {
    const woken = await laptop.window();
    // extension closes its own window when it signs out
    woken.open("/tabs/vault").catch(() => {});
    await woken.page.waitForEvent("close");
  });
  await laptop.button("Log in with passkey").waitFor();
  w.expect("400 POST /identity/connect/token");

  // other person, other vault
  const anna = await w.browser();
  await anna.provider();
  await anna.join(w.invite("anna@example.org"));
  await anna.chooseServer();
  await anna.signIn();
  await anna.reads("Your vault is empty");

  // server dies: vault stays readable, all works again when it is back
  await joe.open("/tabs/vault");
  await w.kill();
  await joe.view("Door code");
  await joe.press("Edit");
  await joe.page.getByLabel(/Item name/).fill("Garage code");
  await joe.page.getByRole("button", { name: "Save", exact: true }).click();
  await joe.reads(/error/i);
  await w.boot();
  await joe.save("Item saved");
  await joe.lists(["Bike lock", "Garage code", "Wifi at home"]);
}));
