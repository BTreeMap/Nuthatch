// What every path starts from: a real server behind a proxy that ends TLS, real Chromium with the official extension,
// the official desktop app, and other websites, all on this machine.
//
//   EXTENSION=<unpacked extension> DESKTOP=<desktop app> node --test e2e/*.test.mjs
//
//   DATABASE_URL   PostgreSQL 18 whose user may create databases, as for cargo test
//   NUTHATCH       server binary (default target/release/nuthatch)
//   CHROME         browser binary (default google-chrome; must allow unpacked extensions)
//
// Needs openssl, psql and xvfb-run.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { X509Certificate, createHash } from "node:crypto";
import { once } from "node:events";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import tls from "node:tls";
import { chromium } from "playwright-core";

const HOST = "vault.example.org";
export const ORIGIN = `https://${HOST}`;
export const SHOP = "https://shop.example.com";
// The store's public key. With it an unpacked copy gets the official id, which is part of what a passkey signs.
const STORE_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmqKbvreshyXRuN2gikeR1idqR6KL0Di89JZcMyD4bjJRZVmQO7aznSGSALIHzSAUGYocUYBNDOP5QAhImxXyQ1qG8+goXs93v9GzrNJETdVuCEhqBggC4/DFabryJZDiKvZ2Jl0DM7MsWdoybZPwrj70V3aJ/nVNOMkf868scNTMliwitCqqjT5baTANsG0DkZWQExD4lSXzSZHH9MEO8q0iZ7RRlNuGRBAkZgNV8FwZRsPKm/rwQ9dy3VpgLcmLp5GiMt+kAEncqKAkuRYnhVXXBsKqIyYTMjHSLkLnpfFySyOPLBdS617i/PGNiP/MT6Xy6z//v5NozUgaAZ4gJQIDAQAB";
const STORE_ID = "nngceckbapebfimnlniiiahkandclblb";

const binary = resolve(process.env.NUTHATCH ?? "target/release/nuthatch");
const failed = resolve("e2e/failed");

/** Runs one path. If it fails, prints every request and keeps pictures of the open tabs. */
export async function path(t, work) {
  const w = await start();
  try {
    await work(w);
    assert.deepEqual(w.refused, [], "no request was refused");
  } catch (e) {
    console.error(w.journal.join("\n"));
    mkdirSync(failed, { recursive: true });
    const name = t.name.replace(/\W+/g, "-");
    for (const [i, page] of w.contexts.flatMap((c) => c.pages()).entries()) {
      console.error(`tab ${i + 1}: ${page.url()}`);
      await page.screenshot({ path: join(failed, `${name}-${i + 1}.png`) }).catch(() => {});
    }
    throw e;
  } finally {
    await w.stop();
  }
}

async function start() {
  const work = mkdtempSync(join(tmpdir(), "nuthatch-e2e-"));
  const file = (name) => join(work, name);

  cpSync(resolve(process.env.EXTENSION), file("extension"), { recursive: true });
  const manifest = JSON.parse(readFileSync(file("extension/manifest.json")));
  writeFileSync(file("extension/manifest.json"), JSON.stringify({ ...manifest, key: STORE_KEY }));

  // Browsers give passkeys only to https. Chromium is told to accept this one key, so no authority is needed.
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", file("key.pem"), "-out",
    file("cert.pem"), "-days", "2", "-subj", `/CN=${HOST}`], { stdio: "pipe" });
  const cert = readFileSync(file("cert.pem"));
  const spki = new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" });
  const pin = createHash("sha256").update(spki).digest("base64");

  const database = `nuthatch_e2e_${process.pid}_${Date.now()}`;
  const url = (name) => process.env.DATABASE_URL.replace(/[^/]+$/, name);
  const sql = (text) => execFileSync("psql", [url("postgres"), "-qc", text]);
  sql(`CREATE DATABASE ${database}`);
  const env = {
    NUTHATCH_ORIGIN: ORIGIN,
    NUTHATCH_SERVER_SECRET: "a secret for tests only, 32 characters or more",
    DATABASE_URL: url(database),
    // it takes a free port itself and says which
    NUTHATCH_LISTEN: "127.0.0.1:0",
  };
  let child, port;
  const boot = async () => {
    child = spawn(binary, ["serve"], { env, stdio: ["ignore", "inherit", "pipe"] });
    let said = "";
    port = await new Promise((done, fail) => {
      child.stderr.on("data", (d) => {
        process.stderr.write(d);
        said += d;
        const at = said.match(/^nuthatch .* on 127\.0\.0\.1:(\d+),/m);
        if (at) done(Number(at[1]));
      });
      child.once("close", () => fail(new Error(`the server ended: ${said}`)));
    });
  };
  const kill = async () => {
    child.kill("SIGKILL");
    await once(child, "exit");
  };
  await boot();

  // Everything else a browser may reach. No name but these resolves, so nothing here depends on the internet.
  const icons = [];
  const sites = {
    "shop.example.com": shop, "shop.example.net": shop, "api.pwnedpasswords.com": leaks, "assets.bitwarden.com": phish,
    "icons.bitwarden.net": (q, r) => {
      icons.push({ url: q.url, headers: q.headers });
      r.setHeader("content-type", "image/png");
      r.end(DOT);
    },
  };
  const others = http.createServer((q, r) => sites[q.headers.host](q, r)).listen(0, "127.0.0.1");
  await once(others, "listening");

  /** every answer of the server */
  const journal = [];
  const refused = [];
  const t0 = Date.now();
  const proxy = tls.createServer({ key: readFileSync(file("key.pem")), cert }, (outer) => {
    const ours = outer.servername === HOST;
    const inner = net.connect(ours ? port : others.address().port, "127.0.0.1");
    if (ours) {
      let asked;
      outer.on("data", (d) => (asked = d.toString("latin1").match(/^[A-Z]+ \S+(?= HTTP)/)?.[0] ?? asked));
      inner.on("data", (d) => {
        const status = d.toString("latin1").match(/^HTTP\/1\.1 (\d+)/)?.[1];
        if (!status) return;
        const line = `${status} ${asked?.replace(/(token=|code=|files\/).*/i, "$1...")}`;
        journal.push(`${((Date.now() - t0) / 1000).toFixed(1)}s ${line}`);
        // where a website changes passwords is for the app to guess
        if (status >= 400 && !asked?.includes(" /icons/change-password-uri")) refused.push(line);
      });
    }
    outer.pipe(inner).pipe(outer);
    outer.on("error", () => inner.destroy());
    inner.on("error", () => outer.destroy());
  }).listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const names = [HOST, ...Object.keys(sites)].map((n) => `MAP ${n}:443 127.0.0.1:${proxy.address().port}`);

  const contexts = [];
  /** A browser with the extension installed. */
  async function browser() {
    const context = await chromium.launchPersistentContext(mkdtempSync(file("profile-")), {
      executablePath: process.env.CHROME ?? execFileSync("which", ["google-chrome"]).toString().trim(),
      headless: false,
      // tall enough for every list: rows out of sight are not on the page
      viewport: { width: 480, height: 1400 },
      args: [
        "--headless=new",
        "--no-sandbox",
        "--no-proxy-server",
        `--host-resolver-rules=${names.join()}, MAP * ~NOTFOUND`,
        `--ignore-certificate-errors-spki-list=${pin}`,
        `--disable-extensions-except=${file("extension")}`,
        `--load-extension=${file("extension")}`,
        // the extension takes "HeadlessChrome" for Safari
        "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
      ],
    });
    contexts.push(context);
    context.setDefaultTimeout(20_000);
    // Once installed, the extension opens a welcome tab in front, and Chrome gives no passkey to a page behind another.
    const [page, welcome = await context.waitForEvent("page")] = context.pages();
    await welcome.close();
    // locking makes the extension reload itself, which an unpacked one survives only in developer mode
    await page.goto("chrome://extensions");
    await page.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true }));
    return new Browser(page, await page.context().newCDPSession(page), journal);
  }

  const apps = [];
  /** The desktop app. Returns a function that finds its page, a new one after each restart. */
  async function desktop() {
    const home = file("desktop");
    mkdirSync(home);
    const { DBUS_SESSION_BUS_ADDRESS, PATH } = process.env;
    apps.push(spawn("xvfb-run", ["-a", process.env.DESKTOP, "--no-sandbox", "--disable-gpu", "--no-proxy-server",
      "--remote-debugging-port=0", `--ignore-certificate-errors-spki-list=${pin}`,
      `--host-resolver-rules=${names.join()}, MAP * ~NOTFOUND`,
    ], { env: { DBUS_SESSION_BUS_ADDRESS, PATH, HOME: home, XDG_CONFIG_HOME: home, TMPDIR: home }, stdio: "ignore", detached: true }));
    return async () => {
      for (const end = Date.now() + 30_000; ; await new Promise((done) => setTimeout(done, 200))) {
        try {
          // the app writes here which port it took
          const [debug] = readFileSync(join(home, "Bitwarden", "DevToolsActivePort"), "utf8").split("\n");
          const context = (await chromium.connectOverCDP(`http://127.0.0.1:${debug}`)).contexts()[0];
          const page = context.pages().find((p) => p.url().startsWith("file:"));
          await page.getByRole("button").first().waitFor({ timeout: 2000 });
          contexts.push(context);
          context.setDefaultTimeout(20_000);
          return page;
        } catch (e) {
          if (Date.now() > end) throw e;
        }
      }
    };
  }

  return {
    journal, refused, icons, contexts, file, boot, kill, browser, desktop,
    invite: (email) => execFileSync(binary, ["invite", email], { env }).toString().trim(),
    /** Refusals that must have come: takes them off the list. */
    expect: (line) => {
      const others = refused.filter((r) => !r.startsWith(line));
      assert.notEqual(others.length, refused.length, `no ${line}, only ${refused}`);
      refused.splice(0, Infinity, ...others);
    },
    stop: async () => {
      for (const app of apps) {
        process.kill(-app.pid, "SIGTERM"); // all it started, so that its display is taken down too
        await once(app, "exit");
      }
      for (const c of contexts) await c.close().catch(() => {});
      child.kill("SIGKILL");
      sql(`DROP DATABASE ${database} WITH (FORCE)`);
      proxy.close();
      others.close();
      rmSync(work, { recursive: true, force: true });
    },
  };
}

/** A website with a login form and passkeys. */
function shop(q, r) {
  r.setHeader("content-type", "text/html");
  r.end(q.url === "/login"
    ? `<!doctype html><title>Shop</title><style>input, button { display: block; width: 300px; margin: 24px; padding: 12px }</style>
       <h1>Log in</h1><form action="/welcome" method="post">
       <input id="email" name="email" type="email" placeholder="Email">
       <input id="password" name="password" type="password" placeholder="Password"><button>Log in</button></form>`
    : `<!doctype html><title>Shop</title><h1>Welcome</h1><script>
       const challenge = new Uint8Array(32);
       const register = async () => (await navigator.credentials.create({ publicKey: {
         rp: { name: "Shop" }, user: { id: new Uint8Array([1]), name: "joe", displayName: "Joe" }, challenge,
         pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { residentKey: "required" } } })).id;
       const signIn = async () => (await navigator.credentials.get({ publicKey: { challenge } })).id;
       </script>`);
}

export const LEAKED = "password123";
/** The list of leaked passwords, with one in it. */
function leaks(q, r) {
  const hash = createHash("sha1").update(LEAKED).digest("hex").toUpperCase();
  r.setHeader("access-control-allow-origin", "*");
  r.end(q.url === `/range/${hash.slice(0, 5)}` ? `${hash.slice(5)}:9` : `${"0".repeat(35)}:1`);
}

/** A picture, one pixel of 1x1. */
const DOT = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");

export const PHISH = "https://shop.example.net";
/** Bitwarden's list of phishing sites, with one in it. */
function phish(q, r) {
  const list = `${PHISH}/login\n`;
  const sha256 = createHash("sha256").update(list).digest("hex");
  r.setHeader("access-control-allow-origin", "*");
  r.end(q.url.endsWith("/manifest.json")
    ? JSON.stringify({ full_list: { sha256, sorted_sha256: sha256 }, patches: [] })
    : list);
}

const exact = (name) => ({ name, exact: typeof name === "string" });

/** One person's browser: a tab, a passkey provider whose user always says yes, and the extension. */
class Browser {
  constructor(page, cdp, journal) {
    this.page = page;
    this.cdp = cdp;
    this.journal = journal;
  }

  /** Ends with the tab's debugging session: tabs that hold passkeys must stay open. */
  async provider(options = {}) {
    await this.cdp.send("WebAuthn.enable", { enableUI: false });
    const { authenticatorId } = await this.cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true, ...options,
      },
    });
    const send = (name, more) => this.cdp.send(`WebAuthn.${name}`, { authenticatorId, ...more });
    return {
      present: (enabled) => send("setAutomaticPresenceSimulation", { enabled }),
      remove: () => send("removeVirtualAuthenticator"),
    };
  }

  /** Another window of this browser, without the passkeys: those belong to the first tab. */
  async window() {
    const opened = this.page.context().waitForEvent("page");
    await this.cdp.send("Target.createTarget", { url: "about:blank", newWindow: true });
    return new Browser(await opened, undefined, this.journal);
  }

  async join(link) {
    await this.page.goto(link);
    await this.press("Create passkey");
    await this.rows("Passkeys").first().waitFor();
  }

  async signInToPage() {
    await this.page.goto("about:blank");
    await this.page.goto(ORIGIN);
    await this.press("Sign in");
    await this.rows("Passkeys").first().waitFor();
  }

  /** On account page: rows below heading, and devices waiting to be let in. */
  rows = (heading) => this.page.locator("section").filter({ has: this.page.getByRole("heading", exact(heading)) }).locator("li");
  waiting = () => this.page.getByRole("region", { name: "Sign-in request" });

  button = (name) => this.page.getByRole("button", exact(name)).first();
  press = (name) => this.button(name).click();
  /** Waits until the words are there to read. */
  reads = (text) => this.page.getByText(text).first().waitFor();
  fill = (label, text) => this.page.getByLabel(label, { exact: true }).first().fill(text);

  // The extension

  /** Opens a screen of the extension afresh. It may be reloading itself. */
  async open(screen) {
    const { page } = this;
    const url = `chrome-extension://${STORE_ID}/popup/index.html?uilocation=popout${screen && `#${screen}`}`;
    for (const end = Date.now() + 15_000; ; ) {
      try {
        // the same address with another # would not load again
        if (page.url().startsWith("chrome-extension:")) await page.goto("about:blank");
        return await page.goto(url);
      } catch (e) {
        if (Date.now() > end) throw e;
        await new Promise((done) => setTimeout(done, 200));
      }
    }
  }

  /**
   * Locking and signing out make the extension restart itself to forget the keys. It closes its own window, and one
   * opened too early never loads. So `work` is done elsewhere, and the restart waited for. Within its first two seconds
   * it also syncs. A sign-in that meets this sync may show no items (2026.11), and a person takes longer than that.
   */
  async restarts(work) {
    const restarted = this.page.context().waitForEvent("serviceworker");
    await work();
    await restarted;
    await this.page.waitForTimeout(3000);
    await this.open("");
  }

  /** Something on the account screen, from another window. */
  async leave(...names) {
    await this.page.goto("about:blank");
    const other = await this.window();
    await other.open("/account-switcher");
    await this.restarts(async () => {
      for (const name of names) await other.page.getByRole("button", exact(name)).last().click();
    });
  }

  /**
   * Goes to the login screen and names the server. "Log in" on the welcome screen is pressed until it works: for a
   * second after that screen shows, the extension reads an old copy of "welcome screen seen" and shows it again.
   */
  async chooseServer() {
    await this.open("");
    const region = this.page.locator("environment-selector button").first();
    const login = this.button("Log in");
    const end = Date.now() + 30_000;
    for (;;) {
      await region.or(login).first().waitFor();
      if (await region.isVisible()) break;
      assert.ok(Date.now() < end, "the extension does not leave its welcome screen");
      // the screen may change under the click
      await login.click({ timeout: 2000 }).catch(() => {});
    }
    await region.click();
    await this.page.getByText(/self-hosted/i).first().click();
    await this.page.getByLabel("Server URL").fill(ORIGIN);
    await this.press("Save");
    await this.reads("self-hosted");
  }

  /** Ends when the extension has asked for news, 3 seconds later. Until then a person has not changed anything yet. */
  async signIn() {
    const before = this.journal.length;
    await this.press("Log in with passkey");
    await this.page.waitForURL(/#\/tabs\/vault/);
    for (const end = Date.now() + 20_000; !this.journal.slice(before).some((l) => l.includes("/revision-date")); ) {
      assert.ok(Date.now() < end, "the extension does not ask for news");
      await this.page.waitForTimeout(100);
    }
  }

  dialog = () => this.page.locator(".cdk-overlay-container");
  answer = (name) => this.dialog().getByRole("button", exact(name)).last().click();
  // by its exact name: rows also show details, such as a key's random fingerprint
  row = (name) => this.page.locator("bit-item").filter({ has: this.page.getByText(name, { exact: true }) }).last();

  async add(type, name) {
    await this.open("/tabs/vault");
    await this.press(/Add$/);
    await this.dialog().getByText(type, { exact: true }).click();
    await this.page.getByLabel(type === "Folder" ? /Folder name/ : /Item name/).fill(name);
  }

  async save(says) {
    await this.page.getByRole("button", { name: "Save", exact: true }).last().click();
    await this.reads(says);
  }

  /** Picks from an item's menu, on the vault screen or another. */
  async choose(name, action, screen = "/tabs/vault") {
    await this.open(screen);
    await this.row(name).getByRole("button", { name: /More options/ }).click();
    await this.dialog().getByText(action, { exact: true }).click();
  }

  async view(name) {
    await this.open("/tabs/vault");
    await this.page.getByRole("button", { name: new RegExp(`View item - ${name}\\b`) }).click();
  }

  /** Waits until a screen lists these items and no others. Favorites show twice. */
  async lists(names, screen = "/tabs/vault") {
    await this.open(screen);
    let seen;
    for (const end = Date.now() + 10_000; Date.now() < end; await this.page.waitForTimeout(100)) {
      const rows = await this.page.locator("bit-item").allInnerTexts();
      seen = [...new Set(rows.map((text) => text.trim().split("\n")[0]))].sort();
      if (seen.join() === names.join()) return;
    }
    assert.deepEqual(seen, names);
  }
}
