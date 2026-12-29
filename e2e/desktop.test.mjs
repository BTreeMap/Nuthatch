// Desktop app: approved on account page, opens the saved vault, in step with extension, signed out from afar, and not by
// loss of data.
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { test } from "node:test";
import { askToEnter, chooseServer, fillImport, fillIn, path, phraseOn, until } from "./world.mjs";

test("the desktop app", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const names = (await w.saved(joe)).items.map(({ name }) => name);
  await joe.chooseServer();
  await joe.signIn();
  // page stays open in first tab, which holds passkey
  const popup = await joe.window();
  await joe.signInToPage();

  const app = await w.desktop();
  let desk = await app();
  const press = (name) => desk.getByRole("button", { name }).first().click();
  // app syncs again 3 s later, and would take back what person has changed by then
  const signIn = () => joe.hears("/revision-date", async () => {
    await askToEnter(desk, "joe@example.org");
    const phrase = await phraseOn(desk);
    const ask = joe.waiting();
    await ask.waitFor();
    assert.ok((await ask.innerText()).includes(phrase), "both show the same phrase");
    await ask.getByRole("button", { name: "Approve" }).click();
    await desk.waitForURL(/#\/vault/);
  });
  await chooseServer(desk);
  await signIn();
  await desk.getByText("Generator", { exact: true }).waitFor();
  assert.equal(await desk.getByText("Send", { exact: true }).count(), 0, "Send is not offered");
  for (const name of names) await desk.getByText(name, { exact: true }).first().waitFor();

  await press(/^(New|Add)$/);
  await desk.locator(".cdk-overlay-container").getByText("Login", { exact: true }).click();
  await desk.getByLabel(/Item name/).fill("Bank");
  await desk.getByLabel("Username").first().fill("joe");
  const save = () => desk.getByRole("button", { name: "Save", exact: true }).click();
  await save();
  await desk.getByText("Item added").waitFor();
  await press("Edit");
  await desk.getByLabel("Username", { exact: true }).first().fill("joe@example.org");
  await save();
  await desk.getByText("Item saved").waitFor();
  await press("More options");
  await desk.getByRole("menuitem", { name: "Clone" }).click();
  await desk.waitForFunction(() => [...document.querySelectorAll("input")].some((i) => i.value === "Bank - Clone"));
  await save();
  await desk.getByText("Bank - Clone", { exact: true }).first().waitFor();
  await press("Import");
  await fillImport(desk, JSON.stringify({ encrypted: false, folders: [], items: [{ type: 1, name: "Old mail", login: { username: "joe" } }] }));
  await press(/^Ok$/i);
  await popup.lists([...names, "Bank", "Bank - Clone", "Old mail"].sort());
  // near top: app draws only rows in sight
  await popup.add("Note", "Door code");
  await popup.save("Item added");
  await desk.getByText("Door code", { exact: true }).first().waitFor();

  // file shows once it is whole
  writeFileSync(w.file("plan.txt"), "a plan");
  await popup.attach("Door code", w.file("plan.txt"));
  await desk.getByText("Door code", { exact: true }).first().click();
  await desk.evaluate(() => {
    const make = URL.createObjectURL;
    URL.createObjectURL = (file) => make.call(URL, (window.given = file));
  });
  await press(/Download plan.txt/);
  await until(desk, async () => (await window.given?.text()) === "a plan");
  await desk.getByRole("button", { name: "Close" }).last().click();
  await w.agree();

  // several at once. Extension can still edit each.
  const dialog = desk.locator(".cdk-overlay-container");
  const several = async (items, does, asks, request) => {
    for (const name of items) await desk.getByRole("checkbox", { name, exact: true }).check();
    await desk.getByRole("button", { name: does, exact: true }).last().click();
    if (does === "Add to folder") {
      await dialog.locator("bit-select").click();
      await desk.keyboard.type("Paperwork");
      await desk.keyboard.press("Enter");
    }
    await joe.hears(`200 ${request}`, () => dialog.getByRole("button", { name: asks }).click());
    await w.agree();
  };
  await several(["Bank", "Door code"], "Add to folder", "Save", "PUT /api/ciphers/move");
  await popup.view("Bank");
  await popup.press("Edit");
  await popup.fill("Username", "joe@example.com");
  await popup.save("Item saved");
  await several(["Bank", "Bank - Clone"], "Archive", "Archive", "PUT /api/ciphers/archive");
  await several(["Old mail", "Door code"], "Delete", "Delete", "PUT /api/ciphers/delete");
  await press("Trash");
  await several(["Old mail", "Door code"], "Permanently delete", "Delete", "DELETE /api/ciphers");

  // what extension does with folders
  await popup.add("Folder", "Home");
  await popup.save("Folder saved");
  await popup.renameFolder("Home", "House");
  await w.agree();
  await popup.deleteFolder("Paperwork");
  await w.agree();

  // it forgets vault at once by ending its own window
  const gone = desk.waitForEvent("crash");
  await joe.press("Sign out Linux");
  await gone;
  desk = await app();
  await signIn();
  await desk.getByText("My mail", { exact: true }).first().waitFor();

  // nobody signed it out, server only lost its data: vault stays
  await joe.page.goto("about:blank");
  await w.kill();
  await w.boot({ DATABASE_URL: w.database() });
  await press(/^(New|Add)$/);
  await desk.locator(".cdk-overlay-container").getByText("Folder", { exact: true }).click();
  await fillIn(desk.getByLabel(/Folder name/i), "Home");
  await joe.hears("503 POST /api/folders", () => desk.getByRole("button", { name: "Save", exact: true }).last().click());
  w.expect("503", { andMore: true });
  await press("Cancel");
  await desk.getByText("My mail", { exact: true }).first().waitFor();
}));
