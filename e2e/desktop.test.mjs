// Desktop app: approved on account page, in step with extension, signed out from afar, and not by loss of data.
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { test } from "node:test";
import { ORIGIN, path } from "./world.mjs";

test("the desktop app", (t) => path(t, async (w) => {
  const joe = await w.browser();
  await joe.provider();
  await joe.join(w.invite("joe@example.org"));
  await joe.chooseServer();
  await joe.signIn();
  // page stays open in first tab, which holds passkey
  const popup = await joe.window();
  await joe.signInToPage();

  const app = await w.desktop();
  let desk = await app();
  const press = (name) => desk.getByRole("button", { name }).first().click();
  const signIn = async () => {
    await desk.locator("input[type=email]").fill("joe@example.org");
    await press("Continue");
    await press("Log in with device");
    const phrase = await desk.getByText(/^\s*\w+(-\w+){4,}\s*$/).first().innerText();
    const ask = joe.waiting();
    await ask.waitFor();
    assert.ok((await ask.innerText()).includes(phrase.trim()), "both show the same phrase");
    await ask.getByRole("button", { name: "Approve" }).click();
    await desk.waitForURL(/#\/vault/);
  };
  await desk.locator("environment-selector button").first().click();
  await desk.getByText(/self-hosted/i).first().click();
  await desk.getByLabel("Server URL").fill(ORIGIN);
  await press("Save");
  await desk.getByText("Environment URLs saved").waitFor();
  await signIn();
  await desk.getByText("Generator", { exact: true }).waitFor();
  assert.equal(await desk.getByText("Send", { exact: true }).count(), 0, "Send is not offered");

  await press(/^(New|Add)$/);
  await desk.locator(".cdk-overlay-container").getByText("Login", { exact: true }).click();
  await desk.getByLabel(/Item name/).fill("Bank");
  await desk.getByLabel("Username").first().fill("joe");
  await desk.getByRole("button", { name: "Save", exact: true }).click();
  await desk.getByText("Item added").waitFor();
  await popup.lists(["Bank"]);
  await popup.add("Note", "Wifi");
  await popup.save("Item added");
  await desk.getByText("Wifi", { exact: true }).first().waitFor();

  // file shows once it is whole
  writeFileSync(w.file("plan.txt"), "a plan");
  await popup.view("Wifi");
  await popup.press("Edit");
  await popup.page.getByText("Attachments").first().click();
  await popup.page.locator("input[type=file]").setInputFiles(w.file("plan.txt"));
  await popup.press("Upload");
  await popup.reads("Attachment saved");
  await desk.getByText("Wifi", { exact: true }).first().click();
  await desk.evaluate(() => {
    const make = URL.createObjectURL;
    URL.createObjectURL = (file) => make.call(URL, (window.given = file));
  });
  await press(/Download plan.txt/);
  await desk.waitForFunction(async () => (await window.given?.text()) === "a plan");

  // it forgets vault at once by ending its own window
  const gone = desk.waitForEvent("crash");
  await joe.press("Sign out Linux");
  await gone;
  desk = await app();
  await signIn();
  await desk.getByText("Wifi", { exact: true }).first().waitFor();

  // nobody signed it out, server only lost its data: vault stays
  await joe.page.goto("about:blank");
  await w.kill();
  await w.boot({ DATABASE_URL: w.database() });
  await press(/^(New|Add)$/);
  await desk.locator(".cdk-overlay-container").getByText("Folder", { exact: true }).click();
  await desk.getByLabel(/Folder name/i).fill("Home");
  await joe.hears("503 POST /api/folders", () => desk.getByRole("button", { name: "Save", exact: true }).last().click());
  w.expect("503");
  await press("Cancel");
  await desk.getByText("Wifi", { exact: true }).first().waitFor();
}));
