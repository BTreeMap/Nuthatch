// Android app: approved on account page, opens the saved vault, in step with extension, keeps a shop's password and passkey,
// opened with a PIN while server is away, signed out from afar, and not by loss of data.
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { test } from "node:test";
import { DOT, ORIGIN, path } from "./world.mjs";

test("the Android app", (t) => path(t, async (w) => {
  const joe = await w.browser();
  const names = (await w.saved(joe)).items.map(({ name }) => name);
  await joe.chooseServer();
  await joe.signIn();
  // page stays open in first tab, which holds passkey
  const popup = await joe.window();
  await joe.signInToPage();

  const phone = await w.android();
  await phone.tap("I understand", "#ChooseLoginButton", "#RegionSelectorDropdown", "Self-hosted");
  await phone.type("#ServerUrlEntry", ORIGIN);
  await phone.tap("#SaveButton");
  await phone.type("#EmailAddressEntry", "joe@example.org");
  await phone.tap("#ContinueButton", "#LogInWithAnotherDeviceButton");
  const [phrase] = (await phone.see(/^\w+(-\w+){4}$/)).words;
  const ask = joe.waiting();
  await ask.waitFor();
  assert.ok((await ask.innerText()).includes(phrase), "both show the same phrase");
  await ask.getByRole("button", { name: "Approve" }).click();

  // without these two, app signs out when it ends
  await phone.tap("#SettingsTab", "#AccountSecuritySettingsButton", "#UnlockWithPinSwitch");
  await phone.type("#AlertInputField", "4321");
  await phone.tap("#AcceptAlertButton", "#VaultTimeoutActionChooser", "Lock");
  // it asks whether this account pays
  w.expect("404 GET /api/account/billing/vnext/subscription");

  await phone.tap("#VaultTab", "#SearchButton");
  await phone.type("#SearchFieldEntry", "My");
  await phone.see(...names);
  await phone.tap("#CloseButton", "#AddItemButton", "Login", "#AcceptAlertButton");
  await phone.type("#ItemNameEntry", "Bank");
  await phone.type("#LoginUsernameEntry", "joe");
  await phone.tap("#SaveButton");
  await phone.see("Login saved");
  await phone.tap("#EditItemButton");
  await phone.type("#LoginUsernameEntry", "2");
  await joe.hears("200 PUT /api/ciphers/", () => phone.tap("#SaveButton"));
  await phone.tap("#HeaderBarOptionsButton", "Clone");
  await joe.hears("200 POST /api/ciphers", () => phone.tap("#SaveButton"));
  await popup.lists([...names, "Bank", "Bank - Clone"].sort());
  writeFileSync(w.file("map.png"), DOT);
  await popup.add("Note", "Wifi");
  await popup.save("Item added");
  await popup.attach("Wifi", w.file("map.png"));
  await phone.tap("#CloseButton", "#CloseButton", "#HeaderBarOptionsButton", "Sync", "#SecureNoteFilter", "Wifi", "map.png");
  await phone.see("Preview");

  // password that a shop's app was given, then shop's passkey
  await phone.shell("am start -W -n org.example.shop/.Shop");
  await phone.type("username", "eve");
  await phone.type("password", "hunter2");
  await phone.tap("Log in", "Save");
  await joe.hears("200 POST /api/ciphers", () => phone.tap("#SaveButton"));
  await phone.shell("am start -W -n org.example.shop/.Shop");
  await phone.tap("Create passkey", "Continue", "Trust", "#AddItemButton");
  await joe.hears("200 POST /api/ciphers", () => phone.tap("#SaveButton"));
  await phone.see("Passkey created");
  await popup.lists([...names, "Bank", "Bank - Clone", "Shop", "Wifi", "org.example.shop"].sort());

  // vault opens without server
  await joe.page.goto("about:blank");
  await w.kill();
  const backup = w.database(true);
  await phone.start();
  await phone.type("#PinEntry", "4321");
  await phone.tap("#UnlockVaultButton", "#SecureNoteFilter");
  await phone.see("Wifi");

  // nobody signed it out, server only lost its data: vault stays
  await w.boot({ DATABASE_URL: w.database() });
  await phone.later();
  await joe.hears("503 POST /identity/connect/token", () => phone.tap("#HeaderBarOptionsButton", "Sync"));
  w.expect("503");
  await phone.see("Wifi");

  // somebody did
  await w.kill();
  await w.boot({ DATABASE_URL: backup });
  await joe.signInToPage();
  await joe.press("Sign out Android");
  await joe.hears("400 POST /identity/connect/token", () => phone.tap("#HeaderBarOptionsButton", "Sync"));
  w.expect("400 POST /identity/connect/token");
  await phone.see("Log in to Bitwarden");
}));
