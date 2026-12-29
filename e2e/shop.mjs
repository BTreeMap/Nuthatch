// A website that checks what it is given, as real ones do: password, one-time code, signature of a passkey. So it is a judge
// of the vault that shares no code with it.
import assert from "node:assert/strict";
import { createHash, createHmac, createPublicKey, randomBytes, verify } from "node:crypto";
import { json, text } from "node:stream/consumers";

export const SHOP = "https://shop.example.com";

/** RFC 6238 */
export function codeAt(ms, secret, seconds = 30) {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const time = Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(Math.floor(ms / 1000 / seconds)));
  const mac = createHmac("sha1", key).update(time).digest();
  return String((mac.readUInt32BE(mac.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const page = (title, body) => `<!doctype html><title>Shop</title>
  <style>input, button { display: block; width: 300px; margin: 24px; padding: 12px }</style><h1>${title}</h1>${body}`;
const form = (action, fields, button) => `<form action="${action}" method="post">
  ${fields.map(([name, type, says, more = ""]) => `<input id="${name}" name="${name}" type="${type}" placeholder="${says}" ${more}>`).join("\n")}
  <button>${button}</button></form>`;
const LOGIN = form("/login", [["email", "email", "Email"], ["password", "password", "Password"]], "Log in");
const CODE = form("/code", [["code", "text", "One-time code", 'autocomplete="one-time-code"']], "Verify");
const CHANGE = form("/password", [
  ["old", "password", "Current password", 'autocomplete="current-password"'],
  ["new", "password", "New password", 'autocomplete="new-password"'],
  ["again", "password", "Confirm new password", 'autocomplete="new-password"'],
], "Change password");
/** Both end in what shop says. */
const PASSKEYS = `<script>
  const ask = async (path, body) => (await fetch(path, { method: "POST", body: JSON.stringify(body) })).json();
  const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  const text = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const register = async () => {
    const challenge = bytes(await ask("/challenge"));
    const { id, response } = await navigator.credentials.create({ publicKey: {
      rp: { name: "Shop" }, user: { id: new Uint8Array([1]), name: "joe", displayName: "Joe" }, challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { residentKey: "required" } } });
    return ask("/register", { id, client: text(response.clientDataJSON), key: text(response.getPublicKey()) });
  };
  const signIn = async () => {
    const challenge = bytes(await ask("/challenge"));
    const { id, response } = await navigator.credentials.get({ publicKey: { challenge } });
    return ask("/passkey", { id, client: text(response.clientDataJSON), about: text(response.authenticatorData), signature: text(response.signature) });
  };
</script>`;

export class Shop {
  /** by email: password, and secret of one-time codes if it wants one */
  accounts = new Map();
  /** by id: public key */
  #passkeys = new Map();
  #challenge;
  /** by cookie: who has given password, and maybe code */
  #visitors = new Map();

  answer = async (q, r) => {
    const say = (title, body = "") => r.setHeader("content-type", "text/html").end(page(title, body));
    const tell = (what) => r.setHeader("content-type", "application/json").end(JSON.stringify(what));
    const cookie = q.headers.cookie?.match(/visitor=(\w+)/)?.[1] ?? randomBytes(8).toString("hex");
    r.setHeader("set-cookie", `visitor=${cookie}; Secure`);
    const email = this.#visitors.get(cookie);
    const account = this.accounts.get(email);
    const go = (place) => r.writeHead(303, { location: place }).end();
    if (q.method === "GET") {
      if (q.url === "/login") return say("Log in", LOGIN);
      if (q.url === "/code") return say("One-time code", CODE);
      if (q.url === "/password") return say("Change password", CHANGE);
      return say(email ? `Welcome, ${email}` : "Welcome", PASSKEYS);
    }
    const sent = Object.fromEntries(new URLSearchParams(q.url.match(/^\/(login|code|password)$/) ? await text(q) : ""));
    switch (q.url) {
      case "/login":
        if (!sent.password || this.accounts.get(sent.email)?.password !== sent.password) return say("Wrong email or password", LOGIN);
        this.#visitors.set(cookie, sent.email);
        return go(this.accounts.get(sent.email).secret ? "/code" : "/welcome");
      case "/code":
        return [-1, 0, 1].some((step) => codeAt(Date.now() + step * 30_000, account.secret) === sent.code.replace(" ", "")) ? go("/welcome") : say("Wrong code", CODE);
      case "/password":
        if (account?.password !== sent.old || !sent.new || sent.new !== sent.again) return say("Not changed", CHANGE);
        account.password = sent.new;
        return say("Password changed");
      case "/challenge":
        return tell((this.#challenge = randomBytes(32).toString("base64")));
      case "/register": {
        const { id, client, key } = await json(q);
        if (!this.#isFresh(client, "webauthn.create")) return tell("refused");
        this.#passkeys.set(id, createPublicKey({ key: Buffer.from(key, "base64"), format: "der", type: "spki" }));
        return tell("registered");
      }
      case "/passkey": {
        const { id, client, about, signature } = await json(q);
        const [data, seen, tag] = [client, about, signature].map((part) => Buffer.from(part, "base64"));
        const isHere = seen.subarray(0, 32).equals(createHash("sha256").update("shop.example.com").digest());
        const signed = Buffer.concat([seen, createHash("sha256").update(data).digest()]);
        const isRight = this.#isFresh(client, "webauthn.get") && isHere && this.#passkeys.has(id) && verify("sha256", signed, this.#passkeys.get(id), tag);
        return tell(isRight ? "signed in" : "refused");
      }
    }
  };

  #isFresh(client, kind) {
    const { type, challenge, origin } = JSON.parse(Buffer.from(client, "base64"));
    return type === kind && origin === SHOP && Buffer.from(challenge, "base64url").equals(Buffer.from(this.#challenge, "base64"));
  }
}

/** Person on shop's pages, in a window beside the extension's. */
export class Visitor {
  constructor({ page }) {
    this.page = page;
  }

  says = (text) => this.page.getByRole("heading", { name: text, exact: true }).waitFor();

  /** Cursor goes to form until extension, which starts with page, offers something. */
  async suggestions() {
    const { page } = this;
    for (const end = Date.now() + 15_000; Date.now() < end; ) {
      await page.locator("#password").focus();
      await page.click("#email");
      for (let i = 0; i < 20; i++) {
        if (page.frames().some((f) => f.url().includes("menu-list"))) return;
        await page.waitForTimeout(50);
      }
    }
    assert.fail("the extension offers nothing in the form");
  }

  /** By hand. Extension reads field 100 ms after last key, sooner than hand reaches button. */
  async write(fields, button) {
    for (const [name, text] of Object.entries(fields)) {
      await this.page.click(`#${name}`);
      await this.page.keyboard.type(text, { delay: 10 });
    }
    await this.page.waitForTimeout(250);
    await this.page.getByRole("button", { name: button }).click();
  }

  async logIn(email, password) {
    await this.page.goto(`${SHOP}/login`);
    await this.suggestions();
    await this.write({ email, password }, "Log in");
    await this.says(`Welcome, ${email}`);
  }

  /** With first login that extension offers. List shows before it listens, and only in empty form. */
  async logInWithVault() {
    const { page } = this;
    await page.goto(`${SHOP}/login`);
    const { x, y, height } = await page.locator("#email").boundingBox();
    const filled = () => page.inputValue("#password");
    for (const end = Date.now() + 20_000; !(await filled()); ) {
      assert.ok(Date.now() < end, "the saved login does not fill the form");
      await this.suggestions();
      await page.waitForTimeout(500);
      await page.mouse.click(x + 60, y + height + 30);
      for (let i = 0; i < 30 && !(await filled()); i++) await page.waitForTimeout(100);
    }
    // 250 ms after last field extension notes that it has filled form. Page is gone sooner = it never offers anything again.
    await page.waitForTimeout(500);
    await page.getByRole("button", { name: "Log in" }).click();
  }

  /**
   * Does `work` and agrees to bar on top of page then. Extension forgets half a form after 1.5 s, and busy machine types with
   * such pauses: tries again.
   */
  async agrees(work, name, says) {
    const { page } = this;
    const find = () => page.frames().find((f) => f.url().includes("notification/bar"));
    for (const end = Date.now() + 45_000; !find(); ) {
      assert.ok(Date.now() < end, "the extension offers nothing");
      // late bar covers form of next try
      await work().catch((e) => assert.ok(find(), e));
      for (let i = 0; i < 100 && !find(); i++) await page.waitForTimeout(100);
    }
    const bar = find();
    // it shows before it listens
    const done = bar.getByText(says).first();
    for (const end = Date.now() + 15_000; !(await done.isVisible()); await page.waitForTimeout(300)) {
      assert.ok(Date.now() < end, `the bar does not say ${says}`);
      await bar.getByRole("button", { name }).first().click({ timeout: 1000 }).catch(() => {});
    }
    // bar left open comes back on next page
    await bar.getByRole("button", { name: "Close" }).first().click();
  }

  /** Extension opens a window of its own and asks which item. */
  async passkey(call) {
    const { page } = this;
    if (page.url() !== `${SHOP}/welcome`) await page.goto(`${SHOP}/welcome`);
    const asked = page.context().waitForEvent("page");
    const answer = page.evaluate(call);
    // closes under click
    const prompt = await asked;
    await prompt.getByRole("button", { name: /Passkey Item/ }).click().catch((e) => assert.ok(prompt.isClosed(), e));
    return answer;
  }
}
