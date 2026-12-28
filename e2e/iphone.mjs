// iPhone app's own code and SDK, without a phone (phones/ios): approved on account page, opens the saved vault, saves items in
// every way that the app has. Extension reads the same.
import assert from "node:assert/strict";
import { test } from "node:test";
import { held, path } from "./world.mjs";

const email = "joe@example.org";
const site = "shop.example.com";
/** Of another password manager, as iOS hands it over: Credential Exchange Format. */
const account = JSON.stringify({
  id: "b3RoZXI", username: "joe", email, collections: [], items: [
    { id: "bWFpbA", title: "Old mail", credentials: [
      { type: "basic-auth", username: { fieldType: "string", value: "joe" }, password: { fieldType: "concealed-string", value: "hunter2" } },
    ] },
    { id: "bm90ZQ", title: "Old note", credentials: [{ type: "note", content: { fieldType: "string", value: "Under the mat" } }] },
  ],
});
const texts = (value) => (value && typeof value === "object" ? Object.values(value).flatMap(texts) : typeof value === "string" ? [value] : []);

test("the iPhone app's code", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const saved = held(await w.saved(joe)).items;
  await joe.signInToPage();
  const phone = await w.iphone();

  const phrase = await phone("ask", { email });
  const ask = joe.waiting();
  await ask.waitFor();
  assert.ok((await ask.innerText()).includes(phrase), "both show the same phrase");
  await joe.hears("200 PUT /api/auth-requests/", () => ask.getByRole("button", { name: "Approve" }).click());
  await phone("enter", { email });
  const shown = JSON.stringify(await phone("show all"));
  assert.deepEqual(texts(saved).filter((text) => !shown.includes(JSON.stringify(text).slice(1, -1))), [], "phone shows every text");

  await phone("clone all");
  await phone("rename all");
  await phone("import", { account });
  await phone("save password", { site, username: "eve", password: "hunter3" });
  await phone("create passkey", { site });
  await phone("use passkey", { site });

  await joe.chooseServer();
  await joe.signIn();
  const { items } = held(await (await joe.window()).export(joe));
  const names = saved.flatMap(({ name }) => [`${name}, changed`, `${name} - Clone, changed`]);
  assert.deepEqual(items.map(({ name }) => name).sort(), [...names, "Old mail", "Old note", "Shop", site].sort());
  const find = (name) => items.find((item) => item.name === name);
  for (const { id, creationDate, revisionDate, name, ...contents } of saved) assert.partialDeepStrictEqual(find(`${name} - Clone, changed`), contents);
  assert.equal(find("Old mail").login.password, "hunter2");
  assert.equal(find("Old note").notes, "Under the mat");
  assert.equal(find(site).login.password, "hunter3");
  assert.equal(find("Shop").login.fido2Credentials[0].rpId, site);
}));
