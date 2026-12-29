// Account page: invitations, passkeys.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ORIGIN, path } from "./world.mjs";

test("an account and its passkeys", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const { page } = joe;
  const note = (text) => page.getByText(text).waitFor();
  const create = async (link) => {
    await page.goto("about:blank");
    await page.goto(link);
    await joe.button("Create passkey").waitFor();
    assert.equal(await page.locator("input").count(), 0, "there is nothing to type");
    assert.equal(await page.getByText("Use the passkey again").count(), 0);
    await joe.press("Create passkey");
  };

  await create(`${ORIGIN}/#invite=made-up`);
  await note("This invitation is invalid or has expired");
  w.expect("400 POST /api/join/options");

  // provider without PRF, and cancelled prompt, leave invitation usable
  const link = w.invite("joe@example.org");
  for (const [options, says] of [
    [{ hasPrf: false }, "Provider lacks WebAuthn PRF"], [{ isUserVerified: false }, "No passkey prompt"],
  ]) {
    const unfit = await joe.provider(options);
    await create(link);
    await note(says);
    await unfit.remove();
  }
  const phone = await joe.provider();
  await create(link.replace("joe", "ann"));
  await note("This invitation is invalid or has expired");
  w.expect("400 POST /api/join/options");
  await create(link);
  await joe.rows("Passkeys").waitFor();
  await create(link);
  await note("This account already exists");
  w.expect("400 POST /api/join/options");

  // every app's login screen offers single sign-on
  await page.goto("about:blank");
  await page.goto(`${ORIGIN}/#/sso?clientId=browser`);
  await note("In the app, choose Log in with passkey");

  // from another provider
  await joe.signInToPage();
  await phone.present(false);
  const key = await joe.provider({ transport: "usb" });
  await note("This is your only passkey.");
  await joe.press("Add passkey");
  await joe.fill("Name", "Security key");
  await joe.press("Add");
  const passkeys = joe.rows("Passkeys");
  await passkeys.nth(1).waitFor();
  assert.match((await passkeys.allInnerTexts()).join(), /Linux passkey.*Security key/s);

  await note("No devices yet");

  // either one opens vault
  await joe.chooseServer();
  await joe.signIn();
  await joe.add("Note", "Wifi");
  await joe.save("Item added");
  await joe.leave("Log out", /^(Log out|Yes)$/);
  await joe.signIn();
  await joe.lists(["Wifi"]);

  // browser may keep a page that person leaves, and show it again: without keys
  await joe.signInToPage();
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await joe.button("Sign in").waitFor();

  // dropped request is sent again
  await page.route("**/api/devices", (r) => r.abort(), { times: 1 });
  await joe.signInToPage();
  // even the one that signed in can go: it opens nothing more, and nobody is signed out
  await joe.press("Remove Security key");
  await joe.press("Remove");
  await passkeys.nth(1).waitFor({ state: "detached" });
  assert.equal(await passkeys.getByRole("button").count(), 0, "the last passkey stays");
  assert.equal(await joe.rows("Devices").count(), 1, "the page is no device");
  assert.equal(await page.getByText("No devices yet").count(), 0);
  await joe.lists(["Wifi"]);
  await page.goto(ORIGIN);
  await joe.press("Sign in");
  await note("This passkey was not accepted");
  w.expect("400 POST /identity/connect/token");
}));
