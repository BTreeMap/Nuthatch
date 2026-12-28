// What every path starts from: a real server behind a proxy that ends TLS, real Chromium with the official extension,
// the official desktop and Android apps, and other websites, all on this machine.
//
//   e2e/apps.sh newest extension desktop && node --test e2e/*.test.mjs
//   e2e/apps.sh newest extension android && node --test e2e/android.mjs
//
//   DATABASE_URL   PostgreSQL 18 whose user may create databases, as for cargo test
//   NUTHATCH       server binary (default target/release/nuthatch)
//   CHROME         browser binary (default google-chrome; must allow unpacked extensions)
//
// Needs openssl, psql and xvfb-run. Android needs adb and an emulator that runs, of a system that lets adb be root.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { X509Certificate, createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { pipeline } from "node:stream";
import { text } from "node:stream/consumers";
import tls from "node:tls";
import { promisify } from "node:util";
import { chromium } from "playwright-core";

const HOST = "vault.example.org";
export const ORIGIN = `https://${HOST}`;
export const SHOP = "https://shop.example.com";
// Store's public key: unpacked copy gets official id, which passkey signs.
const STORE_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmqKbvreshyXRuN2gikeR1idqR6KL0Di89JZcMyD4bjJRZVmQO7aznSGSALIHzSAUGYocUYBNDOP5QAhImxXyQ1qG8+goXs93v9GzrNJETdVuCEhqBggC4/DFabryJZDiKvZ2Jl0DM7MsWdoybZPwrj70V3aJ/nVNOMkf868scNTMliwitCqqjT5baTANsG0DkZWQExD4lSXzSZHH9MEO8q0iZ7RRlNuGRBAkZgNV8FwZRsPKm/rwQ9dy3VpgLcmLp5GiMt+kAEncqKAkuRYnhVXXBsKqIyYTMjHSLkLnpfFySyOPLBdS617i/PGNiP/MT6Xy6z//v5NozUgaAZ4gJQIDAQAB";
const STORE_ID = "nngceckbapebfimnlniiiahkandclblb";

const binary = resolve(process.env.NUTHATCH ?? "target/release/nuthatch");
const failed = resolve("e2e/failed");

/** App's own exports lack these. */
const EXTRA = ["httpAuthenticationEnabled", "passwordRevisionDate"];
/** Export in any order, without empty members. */
export function held(value) {
  if (Array.isArray(value)) return value.map(held).sort((a, b) => String(a?.id).localeCompare(String(b?.id)));
  if (/^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(value)) return Date.parse(value); // app always writes ms, SDK not
  if (!value || typeof value !== "object") return value;
  const members = Object.entries(value).filter(([name, each]) => !EXTRA.includes(name) && each !== null && each !== "" && !(Array.isArray(each) && each.length === 0));
  return Object.fromEntries(members.sort().map(([name, each]) => [name, held(each)]));
}

/** On failure prints every request, keeps pictures of open tabs. */
export async function path(t, work) {
  const w = await start();
  try {
    await work(w);
    assert.deepEqual(w.refused, [], "no request was refused");
    assert.deepEqual(w.odd, [], "every item is one encrypted blob");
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

  cpSync("e2e/apps/extension", file("extension"), { recursive: true });
  const manifest = JSON.parse(readFileSync(file("extension/manifest.json")));
  writeFileSync(file("extension/manifest.json"), JSON.stringify({ ...manifest, key: STORE_KEY }));

  // Passkeys need https. Chromium is told to accept this one key: no authority needed.
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", file("key.pem"), "-out",
    file("cert.pem"), "-days", "2", "-subj", `/CN=${HOST}`, "-addext", `subjectAltName=DNS:${HOST}`], { stdio: "pipe" });
  const cert = readFileSync(file("cert.pem"));
  const spki = new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" });
  const pin = createHash("sha256").update(spki).digest("base64");

  const url = (name) => process.env.DATABASE_URL.replace(/[^/]+$/, name);
  const sql = (text) => execFileSync("psql", [url("postgres"), "-qc", text]);
  const databases = [];
  /** Empty, from file, or copy (`true`) of the one in use, which no server may use then. */
  const database = (from) => {
    const name = `nuthatch_e2e_${process.pid}_${Date.now()}`;
    sql(`CREATE DATABASE ${name}${from === true ? ` TEMPLATE ${env.DATABASE_URL.split("/").at(-1)}` : ""}`);
    databases.push(name);
    if (typeof from === "string") execFileSync("psql", [url(name), "-q", "-v", "ON_ERROR_STOP=1", "-f", from], { stdio: ["ignore", "ignore", "inherit"] });
    return url(name);
  };
  const env = {
    NUTHATCH_ORIGIN: ORIGIN,
    NUTHATCH_SERVER_SECRET: "a secret for tests only, 32 characters or more",
    DATABASE_URL: database(),
    // takes free port itself, says which
    NUTHATCH_LISTEN: "127.0.0.1:0",
  };
  let child, port;
  /** `changes`: to its settings, from now on. */
  const boot = async (changes) => {
    Object.assign(env, changes);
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

  // Only these names resolve: nothing depends on internet.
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

  /** every answer of server */
  const journal = [];
  /** answer to next request that begins so never arrives */
  let lost;
  const refused = [];
  /** items that are not one encrypted blob */
  const odd = [];
  /** app's next save gets format of a later release */
  let later = false;
  const t0 = Date.now();
  const proxy = tls.createServer({ key: readFileSync(file("key.pem")), cert }, (outer) => {
    const ours = outer.servername === HOST;
    const inner = net.connect(ours ? port : others.address().port, "127.0.0.1");
    if (ours) {
      let asked;
      let answer = Buffer.alloc(0);
      outer.on("data", (d) => {
        asked = d.toString("latin1").match(/^[A-Z]+ \S+(?= HTTP)/)?.[0] ?? asked;
        const at = later ? d.indexOf(FORMAT) : -1;
        if (at < 0) return;
        d.write("2", at + FORMAT.length - 1);
        later = false;
      });
      inner.on("data", (d) => {
        const status = d.toString("latin1").match(/^HTTP\/1\.1 (\d+)/)?.[1];
        answer = status ? d : Buffer.concat([answer, d]);
        odd.push(...itemsIn(answer).filter((item) => !isBlob(item)).map((item) => `${asked}: ${JSON.stringify(item)}`));
        if (!status) return;
        if (lost && asked?.startsWith(lost)) {
          lost = undefined;
          outer.destroy();
        }
        const line = `${status} ${asked?.replace(/(token=|code=|files\/).*/i, "$1...")}`;
        journal.push(`${((Date.now() - t0) / 1000).toFixed(1)}s ${line}`);
        // app guesses where website changes passwords
        if (status >= 400 && !asked?.includes(" /icons/change-password-uri")) refused.push(line);
      });
    }
    outer.pipe(inner).pipe(outer);
    outer.on("error", () => inner.destroy());
    inner.on("error", () => outer.destroy());
  }).listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const hosts = [HOST, ...Object.keys(sites)].map((name) => `${name}:443`);
  const names = hosts.map((name) => `MAP ${name} 127.0.0.1:${proxy.address().port}`);

  const contexts = [];
  /** With extension installed. */
  async function browser() {
    const context = await chromium.launchPersistentContext(mkdtempSync(file("profile-")), {
      executablePath: process.env.CHROME ?? execFileSync("which", ["google-chrome"]).toString().trim(),
      headless: false,
      // rows out of sight are not on page
      viewport: { width: 480, height: 1400 },
      args: [
        "--headless=new",
        "--no-sandbox",
        "--no-proxy-server",
        `--host-resolver-rules=${names.join()}, MAP * ~NOTFOUND`,
        `--ignore-certificate-errors-spki-list=${pin}`,
        `--disable-extensions-except=${file("extension")}`,
        `--load-extension=${file("extension")}`,
        // extension takes "HeadlessChrome" for Safari
        "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
      ],
    });
    contexts.push(context);
    context.setDefaultTimeout(20_000);
    // Extension opens welcome tab in front, and Chrome gives no passkey to page behind another.
    const [page, welcome = await context.waitForEvent("page")] = context.pages();
    await welcome.close();
    // locking reloads extension, unpacked one survives that only in developer mode
    await page.goto("chrome://extensions");
    await page.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true }));
    return new Browser(page, await page.context().newCDPSession(page), journal);
  }

  /** App's own code and SDK, without a phone: `phones/ios`. Takes what person wants, returns what person sees of it. */
  async function iphone() {
    const phone = spawn("phones/ios/.build/debug/phone", { stdio: ["pipe", "pipe", "inherit"] });
    phones.push({ stop: async () => phone.kill() });
    const lines = createInterface({ input: phone.stdout })[Symbol.asyncIterator]();
    const tell = (what) => phone.stdin.write(`${JSON.stringify(what)}\n`);
    tell({ do: "new", device: randomUUID() });
    return async (what, more) => {
      const now = Date.now() / 1000;
      tell({ do: "clock", wall: now, forward: now });
      tell({ do: what, n: 1, ...more });
      for (;;) {
        const { value } = await lines.next();
        assert.ok(value, `iPhone's program ended at "${what}"`);
        const { at, kept, ask, head, body, done, what: sees, failed, why } = JSON.parse(value);
        if (done) return sees;
        assert.ok(!failed, `iPhone, ${what}: ${why}`);
        if (kept) tell({ do: "go", at });
        if (!ask) continue;
        const [method, path] = ask.split(" ");
        const q = https.request({ port: proxy.address().port, servername: HOST, ca: cert, method, path, headers: { ...head, host: HOST } }).end(body);
        const [r] = await once(q, "response");
        tell({ do: "go", at, status: r.statusCode, body: await text(r) });
      }
    };
  }

  const apps = [];
  /** Returns function that finds its page: new one after each restart. */
  async function desktop() {
    const home = file("desktop");
    mkdirSync(home);
    const { DBUS_SESSION_BUS_ADDRESS, PATH } = process.env;
    const app = spawn("xvfb-run", ["-a", resolve("e2e/apps/desktop/opt/Bitwarden/bitwarden-app"), "--no-sandbox", "--disable-gpu", "--no-proxy-server",
      "--remote-debugging-port=0", `--ignore-certificate-errors-spki-list=${pin}`,
      `--host-resolver-rules=${names.join()}, MAP * ~NOTFOUND`,
    ], { env: { DBUS_SESSION_BUS_ADDRESS, PATH, HOME: home, XDG_CONFIG_HOME: home, TMPDIR: home }, stdio: "ignore", detached: true });
    apps.push({ pid: app.pid, ended: once(app, "exit") });
    return async () => {
      for (const end = Date.now() + 30_000; ; await new Promise((done) => setTimeout(done, 200))) {
        try {
          // app writes here which port it took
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

  // What a phone can be told about its network is one proxy.
  const tunnel = http.createServer().on("connect", (q, outer) => {
    if (!hosts.includes(q.url)) return outer.destroy();
    const inner = net.connect(proxy.address().port, "127.0.0.1", () => outer.write("HTTP/1.1 200 OK\r\n\r\n"));
    pipeline(outer, inner, outer, () => {});
  }).listen(0, "127.0.0.1");
  await once(tunnel, "listening");

  const phones = [];
  /** With app newly installed, on its first screen. */
  async function android() {
    const phone = new Phone();
    phones.push(phone);
    await phone.ready();
    // as if person had installed certificate
    const [hash] = execFileSync("openssl", ["x509", "-subject_hash_old", "-in", file("cert.pem")]).toString().split("\n");
    const certificates = "/data/misc/user/0/cacerts-added";
    await phone.shell(`mkdir -p ${certificates}`);
    await phone.adb("push", file("cert.pem"), `${certificates}/${hash}.0`);
    await phone.shell(`chown -R system:system ${certificates}; chmod -R 755 ${certificates}; restorecon -R ${certificates}`);
    // 10.0.2.2 = this machine. Keyboard on screen would cover buttons.
    await phone.shell(`settings put global http_proxy 10.0.2.2:${tunnel.address().port}; settings put secure show_ime_with_hard_keyboard 0`);
    for (const app of ["apps/android.apk", "shop/shop.apk"]) await phone.adb("install", "-r", `e2e/${app}`);
    await phone.shell(`pm clear ${APP}`);
    // as if person had chosen it in Android's settings
    const service = `${APP}/${APP}.Autofill`;
    await phone.shell(`settings put secure autofill_service ${service}.AutofillService
      for name in credential_service credential_service_primary; do settings put secure $name ${service}.CredentialProviderService; done`);
    await phone.start();
    return phone;
  }

  return {
    journal, refused, odd, icons, contexts, file, database, boot, kill, browser, desktop, android, iphone,
    /** `joe` has the saved vault from now on. Returns its export. */
    saved: async (joe) => {
      const read = (name) => JSON.parse(readFileSync(join(SAVED, name)));
      await joe.provider({ saved: read("passkey.json") });
      await kill();
      await boot({ DATABASE_URL: database(join(SAVED, "server.sql")) });
      return read("export.json");
    },
    url: () => env.DATABASE_URL,
    lose: (begin) => (lost = begin),
    later: () => (later = true),
    invite: (email) => execFileSync(binary, ["invite", email], { env }).toString().trim(),
    /** Refusals that must have come: taken off list. */
    expect: (line) => {
      const others = refused.filter((r) => !r.startsWith(line));
      assert.notEqual(others.length, refused.length, `no ${line}, only ${refused}`);
      refused.splice(0, Infinity, ...others);
    },
    /** Also after crash of app or phone: with anything left open this program never ends, nor says what failed. */
    stop: async () => {
      for (const { pid, ended } of apps) {
        try {
          process.kill(-pid, "SIGTERM"); // all it started, display too
        } catch {}
        await ended;
      }
      for (const phone of phones) await phone.stop().catch(() => {});
      for (const c of contexts) await c.close().catch(() => {});
      child.kill("SIGKILL");
      for (const name of databases) sql(`DROP DATABASE ${name} WITH (FORCE)`);
      proxy.close();
      tunnel.close();
      others.close();
      rmSync(work, { recursive: true, force: true });
    },
  };
}

/** Items of an answer, once all of it is here. */
function itemsIn(answer) {
  const start = answer.indexOf("\r\n\r\n") + 4;
  const head = answer.toString("latin1", 0, start);
  const length = Number(head.match(/^content-length: +(\d+)/im)?.[1]);
  if (!/^content-type: application\/json/im.test(head) || answer.length !== start + length) return [];
  const items = [];
  JSON.parse(answer.toString("utf8", start), (_, value) => (value?.object === "cipherDetails" && items.push(value), value));
  return items;
}

/** In a request. */
const FORMAT = String.raw`{\"format_version\":1`;
/** Item as server has it. App sent only its type, key, reprompt and blob (`data`). */
const MEMBERS =
  "archivedDate,attachments,collectionIds,creationDate,data,deletedDate,edit,favorite,folderId,id,key,object," +
  "organizationId,organizationUseTotp,permissions,reprompt,revisionDate,type,viewPassword";
/** Another member or version = app has changed what it writes. */
function isBlob(item) {
  try {
    return Object.keys(item).sort().join() === MEMBERS && JSON.parse(item.data).format_version === 1;
  } catch {
    return false;
  }
}

/** Website with login form and passkeys. */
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
/** List of leaked passwords, one in it. */
function leaks(q, r) {
  const hash = createHash("sha1").update(LEAKED).digest("hex").toUpperCase();
  r.setHeader("access-control-allow-origin", "*");
  r.end(q.url === `/range/${hash.slice(0, 5)}` ? `${hash.slice(5)}:9` : `${"0".repeat(35)}:1`);
}

/** Vault with one item of every type, one file, as apps wrote it in December 2026. Made by `save.mjs`. */
export const SAVED = "e2e/vaults/2026-12";

/** Picture of one dot. */
export const DOT = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");

export const PHISH = "https://shop.example.net";
/** Bitwarden's list of phishing sites, one in it. */
function phish(q, r) {
  const list = `${PHISH}/login\n`;
  const sha256 = createHash("sha256").update(list).digest("hex");
  r.setHeader("access-control-allow-origin", "*");
  r.end(q.url.endsWith("/manifest.json")
    ? JSON.stringify({ full_list: { sha256, sorted_sha256: sha256 }, patches: [] })
    : list);
}

const exact = (name) => ({ name, exact: typeof name === "string" });

/** Form of extension and desktop app. */
export async function fillImport(page, text) {
  await page.locator("bit-select").last().click();
  await page.keyboard.type("Bitwarden (json)");
  await page.keyboard.press("Enter");
  await page.locator("textarea").last().fill(text);
  await page.getByRole("button", { name: "Import", exact: true }).last().click();
}

/** One person: tab, passkey provider whose user always says yes, extension. */
class Browser {
  constructor(page, cdp, journal) {
    this.page = page;
    this.cdp = cdp;
    this.journal = journal;
  }

  /** Empty, or with `saved` passkey. Ends with tab's debugging session: tabs that hold passkeys must stay open. */
  async provider({ saved, ...options } = {}) {
    await this.cdp.send("WebAuthn.enable", { enableUI: false });
    const { authenticatorId } = await this.cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true, ...options,
      },
    });
    const send = (name, more) => this.cdp.send(`WebAuthn.${name}`, { authenticatorId, ...more });
    if (saved) {
      await send("addCredential", { credential: saved.credential });
      // it does not take secret behind PRF: page gets saved result instead
      await this.page.addInitScript((prf) => {
        const get = navigator.credentials.get.bind(navigator.credentials);
        const first = Uint8Array.from(atob(prf), (c) => c.charCodeAt(0)).buffer;
        navigator.credentials.get = async (ask) => Object.assign(await get(ask), { getClientExtensionResults: () => ({ prf: { results: { first } } }) });
      }, saved.prf);
    }
    return {
      present: (enabled) => send("setAutomaticPresenceSimulation", { enabled }),
      remove: () => send("removeVirtualAuthenticator"),
      credentials: async () => (await send("getCredentials")).credentials,
    };
  }

  /** Without passkeys: those belong to first tab. */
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

  /** Returns path of file. */
  async backUp() {
    const file = this.page.waitForEvent("download");
    await this.press("Download backup");
    return (await file).path();
  }

  async chooseBackup(button, file) {
    const dialog = this.page.waitForEvent("filechooser");
    await this.press(button);
    await (await dialog).setFiles(file);
  }

  /** On account page: rows below heading, devices waiting to be let in. */
  rows = (heading) => this.page.locator("section").filter({ has: this.page.getByRole("heading", exact(heading)) }).locator("li");
  waiting = () => this.page.getByRole("region", { name: "Sign-in request" });

  button = (name) => this.page.getByRole("button", exact(name)).first();
  press = (name) => this.button(name).click();
  reads = (text) => this.page.getByText(text).first().waitFor();
  fill = (label, text) => this.page.getByLabel(label, { exact: true }).first().fill(text);

  // The extension

  /** Afresh: it may be reloading itself. */
  async open(screen) {
    const { page } = this;
    const url = `chrome-extension://${STORE_ID}/popup/index.html?uilocation=popout${screen && `#${screen}`}`;
    for (const end = Date.now() + 15_000; ; ) {
      try {
        // same address with another # would not load again
        if (page.url().startsWith("chrome-extension:")) await page.goto("about:blank");
        return await page.goto(url);
      } catch (e) {
        if (Date.now() > end) throw e;
        await new Promise((done) => setTimeout(done, 200));
      }
    }
  }

  /**
   * Locking and signing out restart extension, which closes its own window; one opened too early never loads.
   * So `work` runs elsewhere and restart is waited for. It also syncs in its first two seconds: sign-in that meets this
   * may show no items (2026.11), and person takes longer than that.
   */
  async restarts(work) {
    const restarted = this.page.context().waitForEvent("serviceworker");
    await work();
    await restarted;
    await this.page.waitForTimeout(3000);
    await this.open("");
  }

  /** Computer sleeps for two hours: extension's worker is gone, with its socket, and its token is old. */
  async sleeps() {
    await this.open("");
    const cdp = await this.page.context().newCDPSession(this.page);
    await cdp.send("ServiceWorker.enable");
    await this.page.evaluate(async () => {
      const all = await chrome.storage.session.get(null);
      const name = Object.keys(all).find((key) => key.endsWith("_token_accessToken"));
      const [head, about, tag] = JSON.parse(all[name].value).split(".");
      // only extension reads this part, server never does
      const old = JSON.stringify({ ...JSON.parse(atob(about)), exp: Date.now() / 1000 - 3600 });
      const value = JSON.stringify([head, btoa(old).replace(/=+$/, ""), tag].join("."));
      await chrome.storage.session.set({ [name]: { ...all[name], value } });
    });
    await this.page.goto("about:blank");
    await cdp.send("ServiceWorker.stopAllWorkers");
  }

  /** On account screen, from other window. */
  async leave(...names) {
    await this.page.goto("about:blank");
    const other = await this.window();
    await other.open("/account-switcher");
    await this.restarts(async () => {
      for (const name of names) await other.page.getByRole("button", exact(name)).last().click();
    });
  }

  /**
   * Names server on login screen. "Log in" of welcome screen is pressed until it works: for a second
   * extension reads old copy of "welcome screen seen" and shows it again.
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
      // screen may change under click
      await login.click({ timeout: 2000 }).catch(() => {});
    }
    await region.click();
    await this.page.getByText(/self-hosted/i).first().click();
    await this.page.getByLabel("Server URL").fill(ORIGIN);
    await this.press("Save");
    await this.reads("self-hosted");
  }

  /** Ends once server has answered something so. */
  async hears(answer, work) {
    const before = this.journal.length;
    await work();
    for (const end = Date.now() + 20_000; !this.journal.slice(before).some((line) => line.includes(answer)); ) {
      assert.ok(Date.now() < end, `no ${answer}`);
      await this.page.waitForTimeout(100);
    }
  }

  /** Extension asks for news 3 s later: person has changed nothing before that. */
  signIn = () => this.hears("/revision-date", async () => {
    await this.press("Log in with passkey");
    await this.page.waitForURL(/#\/tabs\/vault/);
  });

  dialog = () => this.page.locator(".cdk-overlay-container");
  answer = (name) => this.dialog().getByRole("button", exact(name)).last().click();
  // exact: rows also show details, such as random fingerprint of key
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

  /** `password`: of sealed file. */
  async import(text, password) {
    await this.open("/import");
    await fillImport(this.page, text);
    if (!password) return;
    await this.dialog().locator("input").fill(password);
    await this.answer(/Import/);
  }

  /** Extension asks for code, account page in `page` shows it. */
  async export(page) {
    await this.open("/export");
    await this.press("Export");
    await this.reads("Code sent");
    await page.signInToPage();
    await this.dialog().locator("input").fill(await page.button(/Copy code \d{6}/).innerText());
    const file = this.page.waitForEvent("download");
    await this.answer("Continue");
    return JSON.parse(readFileSync(await (await file).path()));
  }

  /** From item's menu, on vault screen or other. */
  async choose(name, action, screen = "/tabs/vault") {
    await this.open(screen);
    await this.row(name).getByRole("button", { name: /More options/ }).click();
    await this.dialog().getByText(action, { exact: true }).click();
  }

  async view(name) {
    await this.open("/tabs/vault");
    await this.page.getByRole("button", { name: new RegExp(`View item - ${name}\\b`) }).click();
  }

  /** App leaves this screen by itself afterwards. */
  async attach(name, file) {
    await this.view(name);
    await this.press("Edit");
    await this.page.getByText("Attachments").first().click();
    await this.page.locator("input[type=file]").setInputFiles(file);
    await this.press("Upload");
    await this.reads("Attachment saved");
  }

  /** These items and no others. Favorites show twice. */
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

const APP = "com.x8bit.bitwarden";

/** Android app. `what` = `#name` that its makers gave a part for tests of their own, or what part says. */
class Phone {
  // never blocks: server's proxy is in this program
  adb = async (...words) => (await promisify(execFile)("adb", words, { timeout: 120_000 })).stdout;
  shell = (command) => this.adb("shell", command);

  /** Its system has started and adb is root. Until then any call may fail. */
  async ready() {
    for (const end = Date.now() + 180_000; ; await new Promise((done) => setTimeout(done, 1000))) {
      const says = await this.adb("root").then(() => this.shell("id -u; getprop sys.boot_completed")).catch((e) => e.message);
      if (says === "0\n1\n") return;
      assert.ok(Date.now() < end, `phone does not start: ${says}`);
    }
  }

  start = () => this.shell(`am force-stop ${APP}; am start -W -n ${APP}/.MainActivity`);
  stop = () => this.shell(`am force-stop ${APP}; settings put global http_proxy :0; settings put global auto_time 1`);

  /** Two hours pass on its clock: token is old. */
  later = () => this.shell(`settings put global auto_time 0; date @${Math.floor(Date.now() / 1000) + 7200}`);

  /** Waits for all of them on screen that has come to rest. Returns first. */
  async see(...all) {
    for (const end = Date.now() + 20_000; ; ) {
      const parts = [...(await this.adb("exec-out", "uiautomator dump /dev/tty")).matchAll(/<node [^>]+>/g)].map(([node]) => {
        const [text, id, says] = ["text", "resource-id", "content-desc"].map((name) => node.match(` ${name}="([^"]*)"`)[1]);
        const [x1, y1, x2, y2] = node.match(/ bounds="([^"]*)"/)[1].match(/\d+/g).map(Number);
        return { words: [id && `#${id}`, text, says].filter(Boolean), x: (x1 + x2) / 2, y: (y1 + y2) / 2 };
      }).filter(({ words }) => words.length);
      const found = all.map((what) => parts.find(({ words }) => words.some((word) => (what.test ? what.test(word) : what === word))));
      if (!found.includes(undefined)) return found[0];
      const missing = all.filter((_, i) => !found[i]);
      assert.ok(Date.now() < end, `phone shows no ${missing}, but ${parts.map(({ words }) => words.join(" ")).join(", ")}`);
    }
  }

  async tap(...parts) {
    for (const what of parts) {
      const { x, y } = await this.see(what);
      await this.shell(`input tap ${x} ${y}`);
    }
  }

  async type(what, text) {
    await this.tap(what);
    await this.shell(`input text ${text}`);
  }
}
