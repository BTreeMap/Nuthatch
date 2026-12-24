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
    assert.equal(await page.locator("input").count(), 0, "there is nothing to type");
    await joe.press("Create passkey");
  };

  await create(`${ORIGIN}/#invite=made-up`);
  await note("This invitation link is incomplete or has expired.");
  w.expect("403 POST /api/join/options");

  // provider without PRF, and cancelled prompt, leave invitation usable
  const link = w.invite("joe@example.org");
  for (const [options, says] of [
    [{ hasPrf: false }, "does not support the WebAuthn PRF extension"], [{ isUserVerified: false }, "The passkey prompt was closed or timed out."],
  ]) {
    const unfit = await joe.provider(options);
    await create(link);
    await note(says);
    await unfit.remove();
  }
  const phone = await joe.provider();
  await create(link.replace("joe", "ann"));
  await note("This invitation link is incomplete or has expired.");
  w.expect("403 POST /api/join/options");
  await create(link);
  await joe.rows("Passkeys").waitFor();
  await create(link);
  await note("There is already an account with this email address.");
  w.expect("403 POST /api/join/options");

  // every app's login screen offers single sign-on
  await page.goto("about:blank");
  await page.goto(`${ORIGIN}/#/sso?clientId=browser`);
  await note("This server does not support single sign-on.");

  // from another provider
  await joe.signInToPage();
  await phone.present(false);
  const key = await joe.provider({ transport: "usb" });
  await note("This is your only passkey.");
  await joe.press("Add passkey");
  await joe.fill("Name of the passkey", "Security key");
  await joe.press("Add");
  const passkeys = joe.rows("Passkeys");
  await passkeys.nth(1).waitFor();
  assert.match((await passkeys.allInnerTexts()).join(), /First passkey.*Security key/s);

  // either one opens vault
  await joe.chooseServer();
  await joe.signIn();
  await joe.add("Note", "Wifi");
  await joe.save("Item added");
  await joe.leave("Log out", /^(Log out|Yes)$/);
  await joe.signIn();
  await joe.lists(["Wifi"]);

  // dropped request is sent again
  await page.route("**/api/devices", (r) => r.abort(), { times: 1 });
  await joe.signInToPage();
  // even the one that signed in can go: it opens nothing more, and nobody is signed out
  await joe.press("Remove Security key");
  await joe.press("Remove");
  await passkeys.nth(1).waitFor({ state: "detached" });
  assert.equal(await passkeys.getByRole("button").count(), 0, "the last passkey stays");
  assert.equal(await joe.rows("Devices").count(), 1, "the page is no device");
  await joe.lists(["Wifi"]);
  await page.goto(ORIGIN);
  await joe.press("Sign in");
  await note("The server did not accept this passkey.");
  w.expect("400 POST /identity/connect/token");
}));
