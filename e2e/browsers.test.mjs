// A browser over days: closed over night, and shared by two people.
import assert from "node:assert/strict";
import { test } from "node:test";
import { path, until } from "./world.mjs";

const JOE = "joe@example.org", ANNA = "anna@example.org";

test("browsers that were closed over night", (t) => path(t, async (w) => {
  let joe = await w.browser();
  await w.saved(joe);
  await joe.chooseServer();
  await joe.signIn();
  let tablet = await w.browser();
  await joe.letsIn(tablet, JOE);

  // told to stay signed in: has in the morning what others did over night
  await joe.open("/account-security");
  const timeout = joe.page.locator("bit-select").first();
  // page reads what holds now, and writes it over what somebody chose before
  await timeout.locator(".ng-value").waitFor();
  await timeout.click();
  await joe.page.getByRole("option", { name: "Never" }).click();
  await joe.answer("Yes");
  // written last: key that opens vault without him. Chrome has it on disk a moment later.
  await until(joe.page, async () => Object.keys(await chrome.storage.local.get()).some((key) => key.endsWith("_user_auto")));
  await joe.page.waitForTimeout(1000);
  await joe.page.context().close();
  await tablet.add("Note", "Milk");
  await tablet.save("Item added");
  await tablet.choose("My wifi", "Delete");
  await tablet.answer("Yes");
  await tablet.reads("Item sent to trash");
  // it connects once it has started
  await tablet.hears("101 GET /notifications/hub", async () => (joe = await w.browser(joe)));
  await joe.open("/tabs/vault");
  await joe.reads("Milk");
  assert.equal(await joe.row("My wifi").count(), 0);
  await w.agree();

  // else its session ends with browser
  await tablet.page.context().close();
  await joe.add("Note", "Bread");
  await joe.save("Item added");
  tablet = await w.browser(tablet);
  await joe.letsIn(tablet, JOE);
  await tablet.reads("Bread");
  await tablet.add("Note", "Salt");
  await tablet.save("Item added");
}));

test("two people in one browser", (t) => path(t, async (w) => {
  const people = [];
  for (const [email, item] of [[JOE, "His"], [ANNA, "Hers"]]) {
    const one = await w.browser();
    await one.provider();
    await one.join(w.invite(email));
    await one.chooseServer();
    await one.signIn();
    await one.add("Note", item);
    await one.save("Item added");
    people.push(one);
  }
  const [shared, anna] = people;
  await shared.open("/account-switcher");
  await shared.press("Add account");
  await anna.letsIn(shared, ANNA);
  await shared.lists(["Hers"]);
  await shared.add("Note", "Hers too");
  await shared.save("Item added");
  await w.agree();

  const choose = async (email) => {
    await shared.open("/account-switcher");
    await shared.press(new RegExp(email));
    await shared.page.waitForURL(/#\/tabs\//);
  };
  await choose(JOE);
  await shared.lists(["His"]);
  await anna.choose("Hers", "Delete");
  await anna.answer("Yes");
  await anna.reads("Item sent to trash");
  await shared.add("Note", "His too");
  await shared.save("Item added");
  await w.agree();
  await choose(ANNA);
  await shared.lists(["Hers too"]);
  await w.agree();
}));
