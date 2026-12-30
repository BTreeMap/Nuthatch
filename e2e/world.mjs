// What every path starts from: a real server behind a proxy that ends TLS, real Chromium with the official extension,
// the official desktop and Android apps, and other websites, all on this machine.
//
//   e2e/apps.sh newest extension desktop && node --test e2e/*.test.mjs
//   e2e/apps.sh newest extension android && node --test e2e/android.mjs
//   ENGINE=webkit node --test e2e/page.test.mjs         needs no app
//
//   DATABASE_URL   PostgreSQL 18 whose user may create databases, as for cargo test
//   NUTHATCH       server binary (default target/release/nuthatch)
//   CHROME         browser binary (default google-chrome; must allow unpacked extensions)
//   ENGINE         of the browser without apps: chromium (default), firefox, or webkit, which is Safari's, on an iPhone's screen
//
// Needs openssl, psql and xvfb-run. Android needs adb and an emulator that runs, of a system that lets adb be root.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { X509Certificate, createDecipheriv, createHash, createHmac, pbkdf2Sync, randomUUID } from "node:crypto";
import { once } from "node:events";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { pipeline } from "node:stream";
import { text } from "node:stream/consumers";
import { setTimeout as delay } from "node:timers/promises";
import tls from "node:tls";
import { promisify } from "node:util";
import * as engines from "playwright-core";
import { Judge } from "./judge.mjs";
import { Vault } from "./model.mjs";
import { Shop } from "./shop.mjs";

const { chromium } = engines;
const ENGINE = process.env.ENGINE || "chromium";
const HOST = "vault.example.org";
export const ORIGIN = `https://${HOST}`;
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

/** Password-protected export: https://bitwarden.com/help/encrypted-export */
export function unlock(file, password) {
  const { salt, kdfIterations, data } = JSON.parse(file);
  const secret = pbkdf2Sync(password, salt, kdfIterations, 32, "sha256");
  const [enc, mac] = ["enc", "mac"].map((info) => createHmac("sha256", secret).update(`${info}\x01`).digest());
  const [iv, sealed, tag] = data.replace(/^2\./, "").split("|").map((part) => Buffer.from(part, "base64"));
  assert.ok(createHmac("sha256", mac).update(iv).update(sealed).digest().equals(tag), "wrong password");
  const aes = createDecipheriv("aes-256-cbc", enc, iv);
  return JSON.parse(Buffer.concat([aes.update(sealed), aes.final()]));
}

/** On failure prints every request, keeps pictures of open tabs. */
export async function path(t, work, minutes = 10) {
  const w = await start();
  const hangs = delay(minutes * 60_000, undefined, { ref: false }).then(() => assert.fail(`${minutes} minutes are over`));
  try {
    await Promise.race([work(w).then(w.rest).then(() => w.judge.judge()), hangs]);
  } catch (e) {
    console.error(w.journal.join("\n"));
    mkdirSync(failed, { recursive: true });
    const name = t.name.replace(/\W+/g, "-");
    for (const [i, page] of w.contexts.flatMap((c) => c.pages()).entries()) {
      console.error(`tab ${i + 1}: ${page.url()}`);
      await page.screenshot({ path: join(failed, `${name}-${i + 1}.png`), timeout: 5000 }).catch(() => {});
    }
    throw e;
  } finally {
    await w.stop();
  }
}

async function start() {
  const work = mkdtempSync(join(tmpdir(), "nuthatch-e2e-"));
  const file = (name) => join(work, name);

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
    if (changes?.DATABASE_URL) judge.forget();
    child = spawn(binary, ["serve"], { env, stdio: ["ignore", "inherit", "pipe"] });
    port = await new Promise((done, fail) => {
      let said = "";
      createInterface({ input: child.stderr }).on("line", (line) => {
        console.error(line);
        said += `${line}\n`;
        const at = line.match(/^nuthatch .* serving .* on 127\.0\.0\.1:(\d+),/);
        if (at) done(Number(at[1]));
        else judge.odd.push(`server says: ${line}`);
      });
      child.once("close", () => fail(new Error(`the server ended: ${said}`)));
    });
  };
  const kill = async () => {
    child.kill("SIGKILL");
    if (child.exitCode === null && child.signalCode === null) await once(child, "exit");
  };
  const judge = new Judge({
    get: async (what, token) => {
      const r = await fetch(`http://127.0.0.1:${port}/api/${what}`, { headers: { authorization: `Bearer ${token}` } });
      return r.ok ? r.json() : undefined;
    },
    copies: () => copies(),
    restart: async () => {
      await kill();
      await boot();
    },
  });
  await boot();

  // Only these names resolve: nothing depends on internet.
  const icons = [], shop = new Shop();
  const sites = {
    "shop.example.com": shop.answer, "shop.example.net": shop.answer, "api.pwnedpasswords.com": leaks, "assets.bitwarden.com": phish,
    "icons.bitwarden.net": (q, r) => {
      icons.push({ url: q.url, headers: q.headers });
      r.setHeader("content-type", "image/png");
      r.end(DOT);
    },
  };
  const others = http.createServer((q, r) => sites[q.headers.host](q, r)).listen(0, "127.0.0.1");
  await once(others, "listening");

  /** answer to next request of this kind never arrives */
  let lost;
  /** app's next save gets format of a later release */
  let later = false;
  const proxy = tls.createServer({ key: readFileSync(file("key.pem")), cert }, (outer) => {
    const ours = outer.servername === HOST;
    const inner = net.connect(ours ? port : others.address().port, "127.0.0.1");
    if (ours) {
      const asked = [];
      const requests = messages((head) => asked[asked.push(judge.asks(head)) - 1], (request, body) => (request.body = body));
      const answers = messages((head) => ({ ...asked.shift(), status: Number(head.split(" ")[1]) }), (request, body) => judge.hears(request, body));
      outer.on("data", (d) => {
        const at = later ? d.indexOf(FORMAT) : -1;
        if (at >= 0) {
          d.write("2", at + FORMAT.length - 1);
          later = false;
        }
        requests(d);
      });
      inner.on("data", (d) => {
        if (lost && asked[0] && lost.test(`${asked[0].method} ${asked[0].path}`)) {
          lost = undefined;
          outer.destroy();
        }
        // WebKit gives each page behind this header a new process, and its driver then loses one navigation in fifty.
        const opener = ENGINE === "webkit" ? d.indexOf("cross-origin-opener-policy:") : -1;
        if (opener >= 0) d.write("x", opener);
        answers(d);
      });
      inner.on("close", () => asked.splice(0).forEach((request) => judge.hears(request)));
    }
    outer.pipe(inner).pipe(outer);
    outer.on("error", () => inner.destroy());
    inner.on("error", () => outer.destroy());
  }).listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const hosts = [HOST, ...Object.keys(sites)].map((name) => `${name}:443`);
  const names = hosts.map((name) => `MAP ${name} 127.0.0.1:${proxy.address().port}`);

  /** [app, whose, vault] of every app that is signed in, from where it keeps them. */
  const copies = async () => {
    const all = [];
    const keep = (name, store, isInUse) => {
      const read = (kept) => (kept?.__json__ ? JSON.parse(kept.value) : kept) ?? undefined;
      for (const [key, items] of Object.entries(store)) {
        const who = key.match(/^user_(.*)_ciphers_ciphers$/)?.[1];
        if (!who || !items || !isInUse(who, read)) continue;
        all.push([name, who, new Vault(Object.values(read(items)), Object.values(read(store[`user_${who}_folder_folders`]) ?? {}))]);
      }
    };
    for (const [i, context] of browsers.entries()) {
      const tab = await context.newPage();
      await tab.goto(`chrome-extension://${STORE_ID}/manifest.json`);
      const store = await tab.evaluate(async () => ({ ...(await chrome.storage.local.get()), ...(await chrome.storage.session.get()) }));
      await tab.close();
      // items stay when browser ends a session, and second person's account hears nothing until it is chosen
      const isInUse = (who, read) => store[`user_${who}_token_accessToken`] && read(store.global_account_activeAccountId) === who;
      keep(`extension ${i + 1}`, store, isInUse);
    }
    for (const phone of phones.filter((one) => one instanceof Phone)) {
      for (const [who, items, folders] of await phone.keeps(mkdtempSync(file("phone-")))) all.push(["Android app", who, new Vault(items, folders)]);
    }
    for (const { home } of apps) keep("desktop app", JSON.parse(readFileSync(join(home, "Bitwarden", "data.json"))), () => true);
    return all;
  };

  const contexts = [], browsers = [];
  /** With extension installed. `closed`: same browser starts again, which person has closed. */
  async function browser(closed) {
    if (!existsSync(file("extension"))) {
      cpSync("e2e/apps/extension", file("extension"), { recursive: true });
      const manifest = JSON.parse(readFileSync(file("extension/manifest.json")));
      writeFileSync(file("extension/manifest.json"), JSON.stringify({ ...manifest, key: STORE_KEY }));
    }
    const profile = closed?.profile ?? mkdtempSync(file("profile-"));
    const context = await chromium.launchPersistentContext(profile, {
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
    browsers.push(context);
    context.on("close", () => browsers.splice(browsers.indexOf(context), 1));
    context.on("weberror", (e) => e.page()?.url().startsWith(ORIGIN) && judge.odd.push(`page: ${e.error()}`));
    context.setDefaultTimeout(20_000);
    const [page] = context.pages();
    if (closed) {
      // it takes seconds to start: window opened sooner stays empty, and next one too
      await page.goto(`chrome-extension://${STORE_ID}/manifest.json`);
      await until(page, async () => (await chrome.storage.session.get())["session-key"]);
    } else {
      // Extension opens welcome tab in front, and Chrome gives no passkey to page behind another.
      await (context.pages()[1] ?? (await context.waitForEvent("page"))).close();
      // locking reloads extension, unpacked one survives that only in developer mode
      await page.goto("chrome://extensions");
      await page.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true }));
    }
    return Object.assign(new Browser(page, await page.context().newCDPSession(page), judge.journal), { profile });
  }

  let other;
  /** Any other browser, without an app. `passkeys`: what its password manager holds. */
  async function guest(passkeys) {
    other ??= await engines[ENGINE].launch({ proxy: { server: `http://127.0.0.1:${tunnel.address().port}` }, ...(ENGINE === "chromium" && { executablePath: process.env.CHROME, args: ["--no-sandbox"] }) });
    const context = await other.newContext({ ignoreHTTPSErrors: true, ...(ENGINE === "webkit" && engines.devices["iPhone 17"]) });
    contexts.push(context);
    context.setDefaultTimeout(20_000);
    context.on("weberror", (e) => judge.odd.push(`page: ${e.error()}`));
    context.on("console", (line) => line.type() === "error" && !/Failed to load resource|Cross-Origin Request Blocked/.test(line.text()) && judge.odd.push(`page logs: ${line.text()}`));
    // Before any page: timer that page set sooner would go off though page has cleared it.
    await context.clock.install();
    await context.addInitScript(clipboard);
    await passkeys.install(context);
    return new Browser(await context.newPage(), undefined, judge.journal);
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
    apps.push({ home, pid: app.pid, ended: once(app, "exit") });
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

  /** Ends once no account page waits for anything. */
  const rest = async () => {
    const pages = contexts.flatMap((context) => context.pages()).filter((page) => page.url().startsWith(ORIGIN));
    for (const page of pages) await page.locator("[aria-busy=true]").first().waitFor({ state: "detached", timeout: 60_000 });
  };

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
    judge, agree: () => judge.agree(), rest, journal: judge.journal, shop: shop.accounts, icons, contexts, file, database, boot, kill, browser, guest, desktop, android, iphone,
    /** `joe` has the saved vault from now on. Returns its export. */
    saved: async (joe) => {
      await joe?.provider({ saved: passkey });
      await kill();
      await boot({ DATABASE_URL: database(join(SAVED, "server.sql")) });
      return JSON.parse(readFileSync(join(SAVED, "export.json")));
    },
    url: () => env.DATABASE_URL,
    lose: (kind) => (lost = kind),
    later: () => (later = true),
    invite: (email) => execFileSync(binary, ["invite", email], { env }).toString().trim(),
    expect: (...line) => judge.expect(...line),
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
      await other?.close();
      child.kill("SIGKILL");
      for (const name of databases) sql(`DROP DATABASE ${name} WITH (FORCE)`);
      proxy.close();
      tunnel.close();
      others.close();
      rmSync(work, { recursive: true, force: true });
    },
  };
}

/** In every page of `guest`: clipboard of its own, since only Chromium lets a test read the real one. It has Safari's rule: takes
 * text only while somebody presses something. Whoever reads it empties it. */
function clipboard() {
  let held;
  const takes = async (text) => {
    if (!navigator.userActivation.isActive) throw new DOMException("nobody presses anything", "NotAllowedError");
    held = await text;
  };
  const value = {
    writeText: takes,
    write: ([item]) => takes(item.getType("text/plain").then((blob) => blob.text())),
    readText: async () => {
      const text = held;
      held = undefined;
      return text;
    },
  };
  Object.defineProperty(navigator, "clipboard", { value });
}

/** Takes bytes of one direction. `begins` hears head of each message, `ends` what it made of that, and body. */
function messages(begins, ends) {
  let parts = [], have = 0, message, need, isSocket = false;
  return (d) => {
    if (isSocket) return;
    parts.push(d);
    have += d.length;
    while (have) {
      if (!message) {
        const all = Buffer.concat(parts);
        const end = all.indexOf("\r\n\r\n");
        if (end < 0) return;
        const head = all.toString("latin1", 0, end);
        message = begins(head);
        isSocket = /^upgrade: *websocket/im.test(head);
        need = /^HTTP\S+ (1..|204|304)/.test(head) ? 0 : Number(head.match(/^content-length: *(\d+)/im)?.[1] ?? 0);
        parts = [all.subarray(end + 4)];
        have = parts[0].length;
      }
      if (have < need) return;
      const all = Buffer.concat(parts);
      ends(message, all.subarray(0, need));
      message = undefined;
      parts = [all.subarray(need)];
      have = all.length - need;
    }
  };
}

/** In a request. */
const FORMAT = String.raw`{\"format_version\":1`;
export const LEAKED = "password123";
/** List of leaked passwords, one in it. */
function leaks(q, r) {
  const hash = createHash("sha1").update(LEAKED).digest("hex").toUpperCase();
  r.setHeader("access-control-allow-origin", "*");
  r.end(q.url === `/range/${hash.slice(0, 5)}` ? `${hash.slice(5)}:9` : `${"0".repeat(35)}:1`);
}

/** Vault with one item of every type, one file, as apps wrote it in December 2026. Made by `save.mjs`. */
export const SAVED = "e2e/vaults/2026-12";
export const passkey = JSON.parse(readFileSync(join(SAVED, "passkey.json")));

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

/** Until `work` says so in page. It may be async: `waitForFunction` takes any promise for a yes. */
export async function until(page, work) {
  for (const end = Date.now() + 20_000; !(await page.evaluate(work)); await delay(100)) assert.ok(Date.now() < end, `never came: ${work}`);
}

/** Into a field of a dialog. Waits until that stands still: sooner, app loses what was typed. */
export async function fillIn(field, text) {
  await field.click();
  await field.fill(text);
}

const exact = (name) => ({ name, exact: typeof name === "string" });

/** Screens of extension and desktop app on which nobody is signed in. */
export const OUTSIDE = /#\/(login|lock|welcome|intro-carousel|sso|2fa|new-device)/;

/** Where extension and desktop app keep their id. */
export const DEVICE = "global_applicationId_appId";

// Screens that extension and desktop app share

/** On login screen. Always anew: for a moment, while app loads, it says "self-hosted" whatever is chosen. */
export async function chooseServer(page) {
  await page.locator("environment-selector button").first().click();
  await page.locator(".cdk-overlay-container").getByText(/self-hosted/i).click();
  await page.getByLabel("Server URL").fill(ORIGIN);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByText("Environment URLs saved").waitFor();
}

/** From login screen. Person has to approve on another device. */
export async function askToEnter(page, email) {
  await page.locator("input[type=email]").fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: /log in with device/i }).click();
}

/** Five words. A few have a hyphen of their own. */
const PHRASE = /^\s*\w+(-\w+){4,}\s*$/;
export const phraseOn = async (page) => (await page.getByText(PHRASE).first().innerText()).trim();

export async function fillImport(page, text, { format = "Bitwarden (json)", folder } = {}) {
  const choose = async (field, name) => {
    await field.click();
    await page.keyboard.type(name);
    await page.keyboard.press("Enter");
  };
  if (folder) await choose(page.locator("bit-select").nth(1), folder);
  await choose(page.locator("bit-select").last(), format);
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

  /** What `press` puts on clipboard of a browser without apps. */
  async copies(name) {
    await this.press(name);
    let copied;
    for (const end = Date.now() + 20_000; copied === undefined; await delay(50)) {
      assert.ok(Date.now() < end, `nothing copied by ${name}`);
      copied = await this.page.evaluate(() => navigator.clipboard.readText());
    }
    return copied;
  }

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
    await chooseServer(this.page);
  }

  /** Ends once server has answered something so. `answer`: or how to find out afterwards. */
  async hears(answer, work) {
    const before = this.journal.length;
    await work();
    const line = typeof answer === "string" ? answer : await answer();
    for (const end = Date.now() + 20_000; !this.journal.slice(before).some((each) => each.includes(line)); ) {
      assert.ok(Date.now() < end, `no ${line}`);
      await this.page.waitForTimeout(100);
    }
  }

  /** Its id, from a screen of its own. */
  device = () => this.page.evaluate(async (key) => JSON.parse((await chrome.storage.local.get())[key].value), DEVICE);

  /**
   * `work` lets this extension in. It asks for news 3 s later, and what changes just then is missing there until its next sync:
   * so nobody changes anything before that.
   */
  settles = (work) => this.hears(async () => `/revision-date (${(await this.device()).slice(0, 4)})`, async () => {
    await work();
    await this.page.waitForURL(/#\/tabs\/vault/);
  });

  signIn = () => this.settles(() => this.press("Log in with passkey"));

  asksToEnter = (email) => askToEnter(this.page, email);
  phrase = () => phraseOn(this.page);

  /** Extension that is signed in lets in another one, new to this server. */
  async letsIn(other, email) {
    await other.chooseServer();
    await other.asksToEnter(email);
    const phrase = await other.phrase();
    await this.open("/tabs/vault");
    await this.dialog().getByText(phrase, { exact: true }).waitFor();
    await other.settles(() => this.answer("Confirm access"));
  }

  /** From wherever person got: signed in, signed out, or about to add another account. */
  async enterAgain(email) {
    await this.open("");
    await this.page.waitForURL(/#\/\w/);
    // signed in, it opens where person was last
    if (!OUTSIDE.test(this.page.url())) return;
    await this.open("/account-switcher");
    const account = this.button(new RegExp(email));
    await account.or(this.button("Add account")).or(this.page.locator("environment-selector button")).or(this.button("Log in")).first().waitFor();
    if (await account.isVisible()) await account.click();
    else {
      await this.chooseServer();
      await this.asksToEnter(email);
    }
    await this.page.waitForURL(/#\/tabs\//);
  }

  async syncNow() {
    await this.open("/vault-settings");
    await this.press(/^Sync now/);
    await this.reads("Syncing complete");
  }

  dialog = () => this.page.locator(".cdk-overlay-container");
  answer = (name) => this.dialog().getByRole("button", exact(name)).last().click();
  // exact: rows also show details, such as random fingerprint of key
  row = (name) => this.page.locator("bit-item").filter({ has: this.page.getByText(name, { exact: true }) }).last();

  async add(type, name) {
    await this.open("/tabs/vault");
    await this.press(/Add$/);
    await this.dialog().getByText(type, { exact: true }).click();
    await fillIn(this.page.getByLabel(type === "Folder" ? /Folder name/ : /Item name/), name);
  }

  async renameFolder(from, to) {
    await this.open("/folders");
    await this.row(from).getByRole("button").last().click();
    await fillIn(this.page.getByLabel(/Folder name/), to);
    await this.save("Folder saved");
  }

  async deleteFolder(name) {
    await this.open("/folders");
    await this.row(name).getByRole("button").last().click();
    await this.answer(/Delete/);
    await this.answer("Yes");
    await this.reads("Folder deleted");
  }

  async save(says) {
    await this.page.getByRole("button", { name: "Save", exact: true }).last().click();
    await this.reads(says);
  }

  /** `password`: of sealed file. */
  async import(text, { password, ...options } = {}) {
    await this.open("/import");
    await fillImport(this.page, text, options);
    if (!password) return;
    await fillIn(this.dialog().locator("input"), password);
    await this.answer(/Import/);
  }

  /** Extension asks for code, account page in `page` shows it. */
  async export(page) {
    await this.open("/export");
    await this.press("Export");
    await this.reads("Code sent");
    await page.signInToPage();
    await fillIn(this.dialog().locator("input"), await page.button(/Copy code \d{6}/).innerText());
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

  /** Favorites show twice. */
  async view(name) {
    await this.open("/tabs/vault");
    await this.page.getByRole("button", { name: `View item - ${name}` }).first().click();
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

  /** Anew, also when something of its system lies over it. */
  start = () => this.shell(`am force-stop ${APP}; am start -W --activity-clear-task -n ${APP}/.MainActivity`);
  stop = () => this.shell(`am force-stop ${APP}; settings put global http_proxy :0; settings put global auto_time 1`);

  /** Two hours pass on its clock: token is old. */
  later = () => this.shell(`settings put global auto_time 0; date @${Math.floor(Date.now() / 1000) + 7200}`);

  /**
   * What is on its screen, once that has come to rest, from outside in. `words`: names it goes by; `inside`: also those of all
   * that it holds.
   */
  async parts() {
    const all = [], outer = [];
    for (const [, about, isAlone] of (await this.adb("exec-out", "uiautomator dump /dev/tty")).matchAll(/<node ([^>]+?)(\/?)>|<\/node>/g)) {
      if (!about) {
        outer.pop();
        continue;
      }
      // text with " in it stands between two '
      const read = (name) => about.match(`(?:^| )${name}=(["'])(.*?)\\1`)[2];
      const [text, id, says] = ["text", "resource-id", "content-desc"].map(read);
      const [x1, y1, x2, y2] = read("bounds").match(/\d+/g).map(Number);
      const words = [id && `#${id}`, text, says].filter(Boolean);
      for (const each of outer) each.inside.push(...words);
      const part = {
        words, inside: [...words], text, app: read("package"), x: (x1 + x2) / 2, y: (y1 + y2) / 2,
        writes: read("class").endsWith("EditText"), presses: read("clickable") === "true" && read("enabled") === "true",
      };
      all.push(part);
      if (!isAlone) outer.push(part);
    }
    return all;
  }

  /** ms that `see` waits */
  patience = 20_000;

  /** Waits for all of them. Returns first. */
  async see(...all) {
    for (const end = Date.now() + this.patience; ; ) {
      const parts = (await this.parts()).filter(({ words }) => words.length);
      const found = all.map((what) => parts.find(({ words }) => words.some((word) => (what.test ? what.test(word) : what === word))));
      if (!found.includes(undefined)) return found[0];
      // what Bitwarden offers for a field lies over the rest of the screen
      if (parts.some(({ words }) => words.includes("#android:id/autofill_dataset_picker"))) await this.shell("input keyevent BACK");
      const missing = all.filter((_, i) => !found[i]);
      assert.ok(Date.now() < end, `phone shows no ${missing}, but ${parts.map(({ words }) => words.join(" ")).join(", ")}`);
    }
  }

  /** From its first screen. */
  async chooseServer() {
    await this.tap("I understand", "#ChooseLoginButton", "#RegionSelectorDropdown", "Self-hosted");
    await this.type("#ServerUrlEntry", ORIGIN);
    await this.tap("#SaveButton");
  }

  /** From its login screen. Returns phrase. Person has to approve on another device. */
  async asksToEnter(email) {
    await this.type("#EmailAddressEntry", email);
    await this.tap("#ContinueButton", "#LogInWithAnotherDeviceButton");
    return (await this.see(PHRASE)).words[0];
  }

  /** Without a PIN and "Lock", app signs out when it ends. */
  async choosePin(pin) {
    await this.tap("#SettingsTab", "#AccountSecuritySettingsButton", "#UnlockWithPinSwitch");
    await this.type("#AlertInputField", pin);
    await this.tap("#AcceptAlertButton", "#VaultTimeoutActionChooser", "Lock");
  }

  async unlock(pin) {
    await this.type("#PinEntry", pin);
    await this.tap("#UnlockVaultButton");
  }

  /** From vault screen. */
  sync = () => this.tap("#HeaderBarOptionsButton", "Sync");

  /** [user's id, items, folders] of each account that app keeps. `folder`: for a copy of its database. */
  async keeps(folder) {
    for (const end of ["", "-wal", "-shm"]) await this.adb("pull", `/data/data/${APP}/databases/vault_database${end}`, folder).catch(() => {});
    const db = new DatabaseSync(join(folder, "vault_database"));
    const folders = db.prepare("SELECT user_id, id, name FROM folders").all();
    const items = db.prepare("SELECT user_id, cipher_json FROM ciphers").all();
    db.close();
    const whose = ({ user_id }) => user_id;
    return [...new Set([...items, ...folders].map(whose))].map((who) => [who, items.filter((one) => whose(one) === who).map(({ cipher_json }) => JSON.parse(cipher_json)), folders.filter((one) => whose(one) === who)]);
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
