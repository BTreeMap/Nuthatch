// Same file in Eider and Nuthatch. Password manager of one person, as iCloud Keychain or Google Password Manager: what one device
// saves, all others have. Stands in place of browser's own prompt, as extensions of such managers do, and does what WebAuthn asks
// of an authenticator.
import { createHash, createHmac, createPrivateKey, createSign, generateKeyPairSync, randomBytes } from "node:crypto";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const raw = (text) => Buffer.from(text, "base64url");

/** Present, verified, may be synced and is. */
const FLAGS = 0x01 | 0x04 | 0x08 | 0x10;
const HAS_KEY = 0x40;

/** Only what an answer needs of CBOR: whole numbers, bytes, text, maps. */
const cbor = (value) => {
  const head = (kind, n) => (n < 24 ? Buffer.from([(kind << 5) | n]) : n < 256 ? Buffer.from([(kind << 5) | 24, n]) : Buffer.from([(kind << 5) | 25, n >> 8, n & 255]));
  if (typeof value === "number") return value < 0 ? head(1, -1 - value) : head(0, value);
  if (typeof value === "string") return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  return Buffer.concat([head(5, value.length), ...value.flat().map(cbor)]);
};

export class Passkeys {
  /** { id, rpId, user, name, privateKey, secret } */
  all = [];
  /** What person does with a prompt: "yes", "no" (closes it), "later" (it stays open until this changes), or "waits" (until page
   * goes). "never": browser shows none. */
  answers = "yes";
  /** Of all that fit, which one they take. */
  choose = (fitting) => fitting.at(-1);
  /** Some managers give a key only when they sign in, not when they save. Others know no PRF at all. */
  prf = "always";
  /** Safari: no prompt unless somebody pressed something. */
  needsPress = false;
  /** Prompt offers several managers, and person takes this one in place of it. */
  picks;
  /** ... for new ones only. */
  saves;
  /** Prompts so far. */
  asked = 0;

  /** One that was written down. */
  static from(written) {
    const key = (text) => createPrivateKey({ key: raw(text), format: "der", type: "pkcs8" });
    return Object.assign(new Passkeys(), { all: written.map((p) => ({ ...p, id: raw(p.id), user: raw(p.user), privateKey: key(p.privateKey), secret: raw(p.secret) })) });
  }

  /** In every page of this browser. */
  async install(context) {
    await context.exposeBinding("askManager", ({ frame }, what, options, isPressed) => this.#answer(what, options, isPressed, new URL(frame.url()).origin));
    await context.addInitScript(() => {
      const plain = (value) =>
        value instanceof ArrayBuffer || ArrayBuffer.isView(value) ? { bytes: btoa(String.fromCharCode(...new Uint8Array(value.buffer ?? value, value.byteOffset ?? 0, value.byteLength))) }
        : Array.isArray(value) ? value.map(plain)
        : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plain(v)]))
        : value;
      const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;
      const ask = (what) => async ({ publicKey }) => {
        const { error, id, response, made, prf } = await window.askManager(what, plain(publicKey), navigator.userActivation.isActive);
        if (error) throw new DOMException(`${error} of the password manager`, error);
        return {
          id, rawId: bytes(id), type: "public-key", authenticatorAttachment: "platform",
          response: {
            ...Object.fromEntries(Object.entries(response).map(([k, v]) => [k, bytes(v)])),
            ...(made && { getAuthenticatorData: () => bytes(made.data), getPublicKey: () => bytes(made.key), getPublicKeyAlgorithm: () => -7 }),
          },
          getClientExtensionResults: () => ({ ...(prf && { prf: { ...prf, ...(prf.results && { results: { first: bytes(prf.results.first) } }) } }) }),
        };
      };
      Object.defineProperty(navigator, "credentials", { value: { create: ask("create"), get: ask("get") } });
    });
  }

  async #answer(what, options, isPressed, origin) {
    this.asked++;
    const other = this.picks ?? (what === "create" && this.saves);
    if (other) return other.#answer(what, options, isPressed, origin);
    if ((this.needsPress && !isPressed) || this.answers === "never") return { error: "NotAllowedError" };
    if (this.answers === "waits") return new Promise(() => {});
    while (this.answers === "later") await new Promise((done) => setTimeout(done, 20));
    if (this.answers === "no") {
      // no person is faster
      await new Promise((done) => setTimeout(done, 600));
      return { error: "NotAllowedError" };
    }
    const part = (value) => Buffer.from(value.bytes, "base64");
    const rpId = what === "create" ? options.rp.id : options.rpId, { hostname } = new URL(origin);
    if (hostname !== rpId && !hostname.endsWith(`.${rpId}`)) return { error: "SecurityError" };
    const said = Buffer.from(JSON.stringify({ type: `webauthn.${what}`, challenge: b64(part(options.challenge)), origin, crossOrigin: false }));
    const salt = options.extensions?.prf?.eval?.first;
    const prf = (secret) => ({ results: { first: b64(this.output(secret, part(salt))) } });
    if (what === "create") {
      if (options.excludeCredentials?.some(({ id }) => this.all.some((mine) => mine.id.equals(part(id))))) return { error: "InvalidStateError" };
      if (!options.pubKeyCredParams.some(({ alg }) => alg === -7)) return { error: "NotSupportedError" };
      const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
      const { x, y } = publicKey.export({ format: "jwk" });
      const passkey = { id: randomBytes(32), rpId, user: part(options.user.id), name: options.user.name, privateKey, secret: randomBytes(32) };
      this.all.push(passkey);
      const key = cbor([[1, 2], [3, -7], [-1, 1], [-2, raw(x)], [-3, raw(y)]]);
      const data = Buffer.concat([sha256(rpId), Buffer.from([FLAGS | HAS_KEY, 0, 0, 0, 0]), Buffer.alloc(16), Buffer.from([0, passkey.id.length]), passkey.id, key]);
      const attestation = cbor([["fmt", "none"], ["attStmt", []], ["authData", data]]);
      return {
        id: b64(passkey.id), response: { attestationObject: b64(attestation), clientDataJSON: b64(said) },
        made: { data: b64(data), key: b64(publicKey.export({ type: "spki", format: "der" })) },
        prf: this.prf === "never" || !options.extensions?.prf ? undefined : { enabled: true, ...(salt && this.prf === "always" && prf(passkey.secret)) },
      };
    }
    const fitting = this.all.filter((mine) => mine.rpId === rpId && (!options.allowCredentials?.length || options.allowCredentials.some(({ id }) => mine.id.equals(part(id)))));
    const mine = fitting.length && this.choose(fitting);
    if (!mine) return { error: "NotAllowedError" };
    const data = Buffer.concat([sha256(rpId), Buffer.from([FLAGS, 0, 0, 0, 0])]);
    const signature = createSign("SHA256").update(Buffer.concat([data, sha256(said)])).sign(mine.privateKey);
    return {
      id: b64(mine.id), response: { authenticatorData: b64(data), clientDataJSON: b64(said), signature: b64(signature), userHandle: b64(mine.user) },
      prf: this.prf === "never" || !salt ? undefined : prf(mine.secret),
    };
  }

  /** As WebAuthn has it: salt under a name of its own, then HMAC with secret of that passkey. */
  output = (secret, salt) => createHmac("sha256", secret).update(sha256(Buffer.concat([Buffer.from("WebAuthn PRF\0"), salt]))).digest();
}
