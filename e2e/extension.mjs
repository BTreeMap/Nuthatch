// The official browser extension against a real server, in real Chrome: what the README promises.
//
//   node e2e/extension.mjs <unpacked extension>    needs Chrome, openssl and certutil (libnss3-tools)
//
//   NUTHATCH   server binary (default target/release/nuthatch)
//   CHROME     browser binary (default google-chrome; must allow unpacked extensions)
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import tls from "node:tls";
import { chromium } from "playwright-core";

const HOST = "vault.example.org";
const ORIGIN = `https://${HOST}`;
// The store's public key. With it an unpacked copy gets the official id, which is part of what a passkey signs.
const STORE_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmqKbvreshyXRuN2gikeR1idqR6KL0Di89JZcMyD4bjJRZVmQO7aznSGSALIHzSAUGYocUYBNDOP5QAhImxXyQ1qG8+goXs93v9GzrNJETdVuCEhqBggC4/DFabryJZDiKvZ2Jl0DM7MsWdoybZPwrj70V3aJ/nVNOMkf868scNTMliwitCqqjT5baTANsG0DkZWQExD4lSXzSZHH9MEO8q0iZ7RRlNuGRBAkZgNV8FwZRsPKm/rwQ9dy3VpgLcmLp5GiMt+kAEncqKAkuRYnhVXXBsKqIyYTMjHSLkLnpfFySyOPLBdS617i/PGNiP/MT6Xy6z//v5NozUgaAZ4gJQIDAQAB";
const STORE_ID = "nngceckbapebfimnlniiiahkandclblb";

const work = mkdtempSync(join(tmpdir(), "nuthatch-e2e-"));
const file = (name) => join(work, name);
const binary = resolve(process.env.NUTHATCH ?? "target/release/nuthatch");
const running = [];
/** every answer, printed when something fails */
const journal = [];

function extension() {
  cpSync(resolve(process.argv[2]), file("extension"), { recursive: true });
  const path = file("extension/manifest.json");
  const manifest = JSON.parse(readFileSync(path));
  writeFileSync(path, JSON.stringify({ ...manifest, key: STORE_KEY }));
  console.log(`extension ${manifest.version}`);
}

/** Passkeys need a page whose certificate the browser trusts: a CA only this test's browser knows. */
function certificate() {
  const openssl = (...args) => execFileSync("openssl", args, { stdio: "pipe", cwd: work });
  const key = ["-newkey", "rsa:2048", "-nodes"];
  openssl("req", "-x509", ...key, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Nuthatch test",
    "-addext", "basicConstraints=critical,CA:TRUE");
  openssl("req", ...key, "-keyout", "key.pem", "-out", "csr.pem", "-subj", `/CN=${HOST}`);
  writeFileSync(file("names"), `subjectAltName=DNS:${HOST}\n`);
  openssl("x509", "-req", "-in", "csr.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "cert.pem",
    "-days", "2", "-extfile", "names");
  mkdirSync(file("home/.pki/nssdb"), { recursive: true });
  const db = `sql:${file("home/.pki/nssdb")}`;
  execFileSync("certutil", ["-d", db, "-N", "--empty-password"], { stdio: "pipe" });
  execFileSync("certutil", ["-d", db, "-A", "-t", "C,,", "-n", "test", "-i", file("ca.pem")], { stdio: "pipe" });
}

const free = () =>
  new Promise((done) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => done(port));
    });
  });

/** The server behind a proxy that ends TLS, as it is meant to run. */
async function server() {
  const [port, secure] = [await free(), await free()];
  mkdirSync(file("data"));
  const env = {
    NUTHATCH_ORIGIN: ORIGIN,
    NUTHATCH_SERVER_SECRET: "a secret for tests only, 32 characters or more",
    NUTHATCH_DATA: file("data"),
    NUTHATCH_LISTEN: `127.0.0.1:${port}`,
  };
  const child = spawn(binary, ["serve"], { env, stdio: ["ignore", "inherit", "inherit"] });
  const refused = [];
  const t0 = Date.now();
  const options = { key: readFileSync(file("key.pem")), cert: readFileSync(file("cert.pem")) };
  const proxy = tls.createServer(options, (outer) => {
    const inner = net.connect(port, "127.0.0.1");
    let asked;
    outer.on("data", (d) => (asked = d.toString("latin1").match(/^[A-Z]+ \S+(?= HTTP)/)?.[0] ?? asked));
    inner.on("data", (d) => {
      const status = d.toString("latin1").match(/^HTTP\/1\.1 (\d+)/)?.[1];
      if (!status) return;
      journal.push(`${((Date.now() - t0) / 1000).toFixed(1)}s ${status} ${asked?.replace(/(token|code)=.*/i, "$1=...")}`);
      // icons are left out on purpose
      if (status >= 400 && !asked?.includes(" /icons/")) refused.push(`${status} ${asked}`);
    });
    outer.pipe(inner).pipe(outer);
    outer.on("error", () => inner.destroy());
    inner.on("error", () => outer.destroy());
  });
  await new Promise((done) => proxy.listen(secure, "127.0.0.1", done));
  running.push(() => (child.kill("SIGKILL"), proxy.close()));
  const invite = () => execFileSync(binary, ["invite"], { env }).toString().trim();
  return { invite, refused, secure };
}

async function browser(secure) {
  const context = await chromium.launchPersistentContext(mkdtempSync(file("profile-")), {
    executablePath: process.env.CHROME ?? execFileSync("which", ["google-chrome"]).toString().trim(),
    headless: false,
    viewport: { width: 480, height: 900 },
    env: { ...process.env, HOME: file("home") },
    args: [
      "--headless=new",
      "--no-sandbox",
      "--no-proxy-server",
      // Nothing else resolves: until it knows our server, the extension asks Bitwarden's which screens to show.
      `--host-resolver-rules=MAP ${HOST}:443 127.0.0.1:${secure}, MAP * ~NOTFOUND`,
      `--disable-extensions-except=${file("extension")}`,
      `--load-extension=${file("extension")}`,
      // the extension takes "HeadlessChrome" for Safari
      "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    ],
  });
  running.push(() => context.close());
  context.setDefaultTimeout(20_000);
  // Once installed, the extension opens a welcome tab in front, and Chrome gives no passkey to a page behind another.
  const [page, welcome = await context.waitForEvent("page")] = context.pages();
  await welcome.close();
  return page;
}

/** A passkey provider with PRF whose user always says yes. */
async function provider(page, transport) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport, hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
    },
  });
  const present = (enabled) =>
    cdp.send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled });
  return { present };
}

const button = (page, name) => page.getByRole("button", { name, exact: typeof name === "string" }).first();
const popup = (page) => page.goto(`chrome-extension://${STORE_ID}/popup/index.html?uilocation=popout`);

/**
 * "Log in" on the welcome screen is pressed until it works: for a second after that screen shows, the extension reads
 * an old copy of "welcome screen seen" and shows it again.
 */
async function toLogin(page) {
  await popup(page);
  const region = page.locator("environment-selector button").first();
  const login = button(page, "Log in");
  const end = Date.now() + 30_000;
  for (;;) {
    await region.or(login).first().waitFor();
    if (await region.isVisible()) break;
    assert.ok(Date.now() < end, "the extension does not leave its welcome screen");
    // the screen may change under the click
    await login.click({ timeout: 2000 }).catch(() => {});
  }
  await region.click();
  await page.getByText(/self-hosted/i).first().click();
  await page.getByLabel("Server URL").fill(ORIGIN);
  await button(page, "Save").click();
  await page.getByText("Accessing: self-hosted").or(page.getByText("self-hosted")).first().waitFor();
}

/**
 * Shows the vault after signing in. In extension 2026.11.2 two overlapping syncs can leave the list loading for
 * good. Bitwarden's later source describes and fixes this; until then "Sync now" in the settings ends it.
 */
async function vault(page, text) {
  await page.waitForURL(/#\/tabs\/vault/);
  const seen = page.getByText(text).first();
  await seen.waitFor({ timeout: 8000 }).catch(async () => {
    console.log("      list stuck loading; synced by hand");
    await button(page, "Settings").or(page.getByRole("link", { name: "Settings" })).first().click();
    await page.getByText("Vault options").or(page.getByRole("link", { name: /^Vault/ })).first().click();
    await page.getByText("Sync", { exact: false }).last().click();
    await page.getByRole("button", { name: /sync/i }).first().click();
    await page.waitForTimeout(1500);
    await popup(page);
    await seen.waitFor();
  });
}

let at;
async function step(name, work) {
  at = name;
  await work();
  console.log(`ok    ${name}`);
}

let pages = [];
try {
  extension();
  certificate();
  const { invite, refused, secure } = await server();
  const first = await browser(secure);
  const second = await browser(secure);
  pages = [first, second];

  await step("the page makes an account with a passkey and no password", async () => {
    const phone = await provider(first, "internal");
    await first.goto(invite());
    assert.equal(await first.locator("input[type=password]").count(), 0);
    await first.fill("#email", "joe@example.org");
    await button(first, "Create a passkey").click();
    await first.locator("#home").waitFor();

    // a second one, from another provider
    await phone.present(false);
    await provider(first, "usb");
    first.once("dialog", (d) => d.accept("Security key"));
    await first.locator("#second button").click();
    await first.locator("#passkeys li").nth(1).waitFor();
    assert.match(await first.locator("#passkeys").innerText(), /Security key/);
    await phone.present(true);
  });

  await step("the extension signs in and unlocks with that passkey", async () => {
    await toLogin(first);
    await button(first, "Log in with passkey").click();
    await vault(first, "Your vault is empty");
  });

  await step("the extension saves an item", async () => {
    await first.getByText("New login", { exact: true }).click();
    await first.getByLabel("Item name").fill("GitHub");
    await first.getByLabel("Username").first().fill("joe");
    await first.locator("input[formcontrolname=password]").fill("correct horse");
    await button(first, "Save").click();
    await first.getByText("Item added").first().waitFor();
  });

  await step("a second browser joins after approval on the page, with the same phrase on both", async () => {
    await toLogin(second);
    await second.locator("input[type=email]").fill("joe@example.org");
    await button(second, "Continue").click();
    await button(second, /log in with device/i).click();
    const phrase = await second.getByText(/^\s*\w+(-\w+){4,}\s*$/).first().innerText();

    await first.goto(ORIGIN);
    await button(first, "Sign in with a passkey").click();
    const ask = first.locator("#asks li");
    await ask.waitFor();
    assert.ok((await ask.innerText()).includes(phrase.trim()), `the page shows another phrase than ${phrase}`);
    await ask.getByText("Approve").click();
    await vault(second, "GitHub");
  });

  await step("a change in one browser reaches the other by itself", async () => {
    await popup(first);
    await first.getByText("GitHub").first().click();
    await button(first, "Edit").click();
    await first.getByLabel("Item name").fill("GitHub, renamed");
    await button(first, "Save").click();
    await second.getByText("GitHub, renamed").first().waitFor();
  });

  at = "no request was refused";
  assert.deepEqual(refused, []);
  console.log(`ok    ${at}`);
} catch (e) {
  console.error(`FAIL  ${at}\n${e.stack}\n${pages.map((p) => p.url()).join("\n")}\n${journal.join("\n")}`);
  for (const [i, page] of pages.entries()) await page.screenshot({ path: `e2e-${i + 1}.png` }).catch(() => {});
  process.exitCode = 1;
} finally {
  for (const stop of running.reverse()) await stop();
  rmSync(work, { recursive: true, force: true });
}
