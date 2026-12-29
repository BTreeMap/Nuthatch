// Account page and vault with no app at hand: on a phone, or on a computer of somebody else. Runs in any engine (`ENGINE`), and
// needs none of the apps.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Passkeys } from "./passkeys.mjs";
import { codeAt } from "./shop.mjs";
import { DOT, ORIGIN, held, passkey, path, unlock } from "./world.mjs";

/** All of every item in the saved vault, each text under its name. *: hidden until he asks */
const SHOWN = {
  "My bank": "Bank: Example Bank | Name on account: Joe Doe | Account type: savings | Account number*: 000123456 | Routing number: 000000000 | Branch number: 001 | IBAN*: GB00EXAM | SWIFT code: EXAMPLEX | PIN*: 1234 | Bank phone: 555-0101",
  "My card": "Name on card: Joe Doe | Card number*: 4111111111111111 | Brand: Visa | Expires: 4 / 2031 | Security code*: 737",
  "My identity": "Name: Mr Joe J Doe | Username: joe | Company: Example | Email: joe@example.org | Phone: 555-0100 | Address: 1 Main St, Floor 2, Desk 3, Toronto ON M5S 2E4, CA | Social security number*: 000-00-0000 | Passport number*: AA000000 | License number*: D0000",
  "My key": "Private key*: not a private key | Public key: ssh-ed25519 AAAA | Fingerprint: SHA256:test",
  "My license": "Name: Joe J Doe | License number*: D0000-00000 | Class: G | Date of birth: 2000-01-02 | Issued by: ON, CA, MTO | Issued: 2024-05-06 | Expires: 2029-05-06",
  "My mail": "Username: joe@example.org | Password*: correct horse | One-time code: 000 000 | Website: mail.example.org | Website: androidapp://org.example.mail | PIN*: 4242 | Paper mail: No | Notes: 你好, two, lines | Passkey: Mail, Joe | Until Dec 1*: battery staple",
  "My passport": "Name: Joe Doe | Passport number*: AA000000 | Type: P | Date of birth: 2000-01-02 | Place of birth: Toronto | Sex: M | Nationality: Canadian | National ID number*: 000 | Issued by: IRCC, CA | Issued: 2024-05-06 | Expires: 2034-05-06",
  "My wifi": "Notes: guest, guest",
};

/** Password manager with passkey of the saved vault. What that is made of nobody knows, only what it gives. */
function keychain() {
  const { credential: { credentialId, rpId, userHandle, userName, privateKey }, prf } = passkey;
  const manager = Passkeys.from([{ id: credentialId, rpId, user: userHandle, name: userName, privateKey, secret: prf }]);
  return Object.assign(manager, { output: (secret) => secret });
}

test("a vault without an app", (t) => path(t, async (w) => {
  const joe = await w.guest(keychain()), { page } = joe;
  const saved = held(await w.saved());
  await joe.signInToPage();
  const start = w.journal.length;
  await page.getByRole("link", { name: /^Vault/ }).click();
  const open = async (name) => {
    await page.locator(".row a").filter({ hasText: name }).last().click();
    await page.getByRole("heading", { name }).waitFor();
    await w.rest();
  };
  const back = () => page.getByRole("link", { name: "Back", exact: true }).click();
  for (const { name } of saved.items) {
    await open(name);
    const secrets = page.getByRole("button", { name: /^Show / });
    const hidden = await secrets.evaluateAll((all) => all.map((one) => one.ariaLabel.slice(5)));
    while (await secrets.count()) await secrets.first().click();
    const facts = await page.locator(".fact").evaluateAll((all) => all.map((one) => ["dt", "dd"].map((part) => one.querySelector(part).innerText.replaceAll("\n", ", "))));
    const seen = facts.map(([label, text]) => `${label}${hidden.includes(label) ? "*" : ""}: ${label === "One-time code" ? text.replace(/\d/g, 0) : text}`);
    assert.equal(seen.join(" | "), SHOWN[name]);
    await back();
  }

  // what somebody needs on a website, without showing it
  await joe.fill("Search", "mail.example");
  assert.equal(await joe.copies("Copy password for My mail"), "correct horse");
  await open("My mail");
  assert.equal(await joe.copies("Copy password"), "correct horse");
  assert.equal(await joe.copies("Copy PIN"), "4242");
  const { totp } = saved.items.find(({ name }) => name === "My mail").login;
  const [before, code, after] = [Date.now(), await joe.copies("Copy One-time code"), Date.now()];
  assert.ok([before, after].some((at) => codeAt(at, totp) === code), code);
  await back();
  assert.equal(await page.getByLabel("Search").inputValue(), "mail.example");
  await joe.fill("Search", "passport");
  await open("My passport");
  const map = page.waitForEvent("download");
  await joe.press("Download map.png");
  assert.ok(readFileSync(await (await map).path()).equals(DOT));

  // after fifteen minutes, and after a reload: passkey, then same item
  await page.clock.setSystemTime(Date.now() + 16 * 60_000);
  await joe.reads("Your session has ended");
  for (const leave of [() => {}, () => page.reload()]) {
    await leave();
    await joe.press("Sign in");
    await page.getByRole("heading", { name: "My passport" }).waitFor();
  }
  const asked = new Set(w.journal.slice(start).map((line) => line.replace(/^\S+ \d+ /, "")).filter((line) => !line.startsWith("GET ")));
  assert.deepEqual([...asked], ["POST /identity/connect/token"], "the page changed something");
}));

test("a backup without an app, and then without the server's data", (t) => path(t, async (w) => {
  const joe = await w.guest(keychain()), { page } = joe;
  const saved = held(await w.saved());
  await joe.signInToPage();
  const backup = await joe.backUp();
  const password = await joe.copies(/^Copy password/);
  assert.partialDeepStrictEqual(held(unlock(readFileSync(backup), password)), saved);
  await joe.signInToPage();
  await joe.chooseBackup("Choose backup", backup);
  assert.equal(await joe.copies(/^Copy password/), password);

  await w.kill();
  await w.boot({ DATABASE_URL: w.database(false) });
  const before = w.journal.length;
  await page.goto("about:blank");
  await page.goto(ORIGIN);
  await joe.chooseBackup("Backup password", backup);
  assert.equal(await joe.copies("Copy password"), password);
  assert.deepEqual(w.journal.slice(before).filter((line) => / \/(api|identity)\//.test(line)), [], "the server gave only the page");
}));

test("an account without an app", (t) => path(t, async (w) => {
  const icloud = new Passkeys(), google = new Passkeys();
  const joe = await w.guest(icloud), { page } = joe;
  const link = w.invite("joe@example.org");
  // each of these leaves the invitation usable
  for (const [unfit, says] of [[{ prf: "never" }, "Provider lacks WebAuthn PRF"], [{ answers: "never" }, "No passkey prompt"]]) {
    const { prf, answers } = icloud;
    Object.assign(icloud, unfit);
    await page.goto("about:blank");
    await page.goto(link);
    await joe.press("Create passkey");
    await joe.reads(says);
    Object.assign(icloud, { prf, answers });
  }
  await joe.join(link);
  await joe.reads("This is your only passkey.");

  // some managers tell the secret only when somebody signs in
  Object.assign(icloud, { picks: Object.assign(google, { prf: "later" }) });
  await joe.press("Add passkey");
  await joe.fill("Name", "Google");
  await joe.press("Add");
  const passkeys = joe.rows("Passkeys");
  await passkeys.nth(1).waitFor();
  // the one that signed in can go, and nobody is signed out
  await passkeys.filter({ hasNotText: "Google" }).getByRole("button", { name: /^Remove / }).click();
  await joe.press("Remove");
  await passkeys.nth(1).waitFor({ state: "detached" });
  await joe.signInToPage();
  assert.match(await passkeys.first().innerText(), /^Google/);
  icloud.picks = undefined;
  await page.goto("about:blank");
  await page.goto(ORIGIN);
  await joe.press("Sign in");
  await joe.reads("This passkey was not accepted");
  w.expect("400 POST /identity/connect/token");
}));
