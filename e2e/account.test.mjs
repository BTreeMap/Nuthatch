// The account page: invitations, passkeys, deletion.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ORIGIN, path } from "./world.mjs";

test("an account from invitation to deletion", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const { page } = joe;
  const note = (text) => page.locator("#note").filter({ hasText: text }).waitFor();
  const create = async (link) => {
    await page.goto("about:blank");
    await page.goto(link);
    assert.equal(await page.locator("input").count(), 0, "there is nothing to type");
    await joe.press("Create passkey");
  };

  await create(`${ORIGIN}/#invite=made-up`);
  await note("This invitation link is incomplete or has expired.");
  w.expect("403 POST /api/join/options");

  // a provider that cannot hold a key, and a person who changes their mind, leave the invitation as it was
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
  await page.locator("#home").waitFor();
  await create(link);
  await note("There is already an account with this email address.");
  w.expect("403 POST /api/join/options");

  // the login screen of every app offers single sign-on
  await page.goto("about:blank");
  await page.goto(`${ORIGIN}/#/sso?clientId=browser`);
  await note("This server does not support single sign-on.");

  // a second passkey, from another provider
  await joe.signInToPage();
  await phone.present(false);
  const key = await joe.provider({ transport: "usb" });
  page.once("dialog", (d) => d.accept("Security key"));
  await page.locator("#second button").click();
  await note("The passkey is added.");
  const passkeys = page.locator("#passkeys li");
  assert.match((await passkeys.allInnerTexts()).join(), /First passkey.*Security key/s);

  // either one opens the vault in the extension
  await joe.chooseServer();
  await joe.signIn();
  await joe.add("Note", "Wifi");
  await joe.save("Item added");
  await joe.leave("Log out", /^(Log out|Yes)$/);
  await joe.signIn();
  await joe.lists(["Wifi"]);

  // removing one signs out every device at once; the other still opens everything
  await joe.signInToPage();
  page.once("dialog", (d) => d.accept());
  await joe.restarts(async () => {
    await passkeys.filter({ hasText: "First passkey" }).getByText("Remove").click();
    await note("all your devices are signed out.");
  });
  // a dropped request is sent again
  await page.route("**/api/accounts/profile", (r) => r.abort(), { times: 1 });
  await joe.signInToPage();
  assert.equal(await passkeys.count(), 1);
  assert.equal(await passkeys.getByText("Remove").count(), 0, "the last passkey stays");
  await joe.open("");
  await joe.signIn();
  await joe.lists(["Wifi"]);

  // gone means gone, and the address is free again
  await joe.signInToPage();
  page.once("dialog", (d) => d.accept());
  await joe.restarts(async () => {
    await joe.press("Delete account");
    await note("Your account is deleted.");
  });
  await joe.button("Log in with passkey").waitFor();
  await page.goto(ORIGIN);
  await joe.press("Sign in with passkey");
  await note("The server did not accept this passkey.");
  w.refused.length = 0;
  await key.remove();
  await phone.remove();
  await joe.provider();
  await create(w.invite("joe@example.org"));
  await page.locator("#home").waitFor();
}));
