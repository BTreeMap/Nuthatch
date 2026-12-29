// Server lost its data or its secret. App may hold last copy of vault then: no answer may make it sign out.
//
// Two answers of 503 from one address at most, then something that must work there: Chrome holds back extension's next
// request to it, for seconds at first (ERR_TEMPORARILY_THROTTLED).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ORIGIN, path } from "./world.mjs";

for (const [name, copy] of [["a backup from before the sign-in", true], ["an empty database", false]]) {
  test(`a server with ${name}`, (t) => path(t, async (w) => {
    const joe = await w.browser();
    await joe.provider();
    await joe.join(w.invite("joe@example.org"));
    await w.kill();
    const DATABASE_URL = w.database(copy);
    await w.boot();
    await joe.chooseServer();
    await joe.signIn();
    await joe.add("Note", "Wifi");
    await joe.save("Item added");

    await w.kill();
    await w.boot({ DATABASE_URL });
    await joe.add("Folder", "Home");
    await joe.hears("503 POST /api/folders", () => joe.press("Save"));
    await joe.lists(["Wifi"]);
    await joe.sleeps();
    await joe.hears("503 POST /identity/connect/token", () => joe.lists(["Wifi"]));
    w.expect("503", { andMore: true });
  }));
}

test("a server with another secret", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite("joe@example.org"));
  await joe.chooseServer();
  await joe.signIn();
  await joe.add("Note", "Wifi");
  await joe.save("Item added");

  await w.kill();
  await w.boot({ NUTHATCH_SERVER_SECRET: "another secret, 32 characters or more" });
  // extension sends folders itself and items through its SDK, and hears refusals differently
  await joe.add("Folder", "Home");
  await joe.hears("503 POST /api/folders", () => joe.press("Save"));
  await joe.add("Note", "Door code");
  await joe.save(/does not recognize this session/);
  w.expect("503", { andMore: true });
  await joe.sleeps();
  await joe.hears("200 POST /identity/connect/token", () => joe.lists(["Wifi"]));
  await joe.add("Note", "Door code");
  await joe.save("Item added");
  await joe.lists(["Door code", "Wifi"]);
}));

test("backups open with a newer passkey, and with a passkey alone once the server has lost its data", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const { page } = joe;
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: ORIGIN });
  const phone = await joe.provider();
  await joe.join(w.invite("joe@example.org"));
  await joe.chooseServer();
  await joe.signIn();
  await joe.add("Note", "Wifi");
  await joe.save("Item added");
  await joe.leave("Log out", /^(Log out|Yes)$/);
  const shown = () => joe.button(/^Copy password/).getAttribute("title");
  await joe.signInToPage();
  const old = await joe.backUp();
  const password = await shown();

  await phone.present(false);
  const key = await joe.provider({ transport: "usb" });
  await joe.press("Add passkey");
  await joe.fill("Name", "Security key");
  await joe.press("Add");
  await joe.reads(/^Passkey added since/);
  await joe.signInToPage();
  // whole vault leaves at once: passkey again, if its last use was over two minutes ago
  const TOUCH = "200 POST /identity/connect/token";
  await page.clock.setSystemTime(Date.now() + 2 * 60_000);
  await joe.hears(TOUCH, () => joe.chooseBackup("Choose backup", old));
  assert.equal(await shown(), password, "a newer passkey opens an old backup");

  // made with phone, which is lost together with database
  await key.present(false);
  await phone.present(true);
  await joe.signInToPage();
  await page.clock.setSystemTime(Date.now() + 5 * 60_000);
  let backup;
  await joe.hears(TOUCH, async () => (backup = await joe.backUp()));
  assert.equal(await page.getByText(/^Passkey added since/).count(), 0);
  assert.notEqual(await shown(), password, "each backup has its own password");
  await phone.remove();
  await key.present(true);
  await w.kill();
  await w.boot({ DATABASE_URL: w.database(false) });
  const before = w.journal.length;
  await page.goto("about:blank");
  await page.goto(ORIGIN);
  await joe.chooseBackup("Backup password", backup);
  await joe.press("Copy password");
  const asked = w.journal.slice(before).filter((line) => / \/(api|identity)\//.test(line));
  assert.deepEqual(asked, [], "the server gave only the page");
  const found = await page.evaluate(() => navigator.clipboard.readText());

  const again = await w.browser();
  await again.provider();
  await again.join(w.invite("joe@example.org"));
  await again.chooseServer();
  await again.signIn();
  await again.import(readFileSync(backup, "utf8"), { password: found });
  await again.reads("A total of 1 items were imported.");
  await again.lists(["Wifi"]);
}));
