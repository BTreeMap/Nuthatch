// Server lost its data or its secret. App may hold last copy of vault then: no answer may make it sign out.
//
// Two answers of 503 from one address at most, then something that must work there: Chrome holds back extension's next
// request to it, for seconds at first (ERR_TEMPORARILY_THROTTLED).
import { test } from "node:test";
import { path } from "./world.mjs";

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
    w.expect("503");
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
  w.expect("503");
  await joe.sleeps();
  await joe.hears("200 POST /identity/connect/token", () => joe.lists(["Wifi"]));
  await joe.add("Note", "Door code");
  await joe.save("Item added");
  await joe.lists(["Door code", "Wifi"]);
}));
