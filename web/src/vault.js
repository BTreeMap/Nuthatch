// Keys and passkeys. Everything secret stays in this file's variables; the server gets wrapped keys only.
import * as sdk from "./sdk.js";

const { PureCrypto, UnsignedSharedKeyNamespace, PublicKeyEncryptionAlgorithm } = sdk;
const utf8 = new TextEncoder();

export const b64 = (bytes) => {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
};
export const b64url = (bytes) => b64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
export const unb64 = (text) =>
  Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

let started;
/** Loads Bitwarden's SDK, once. */
export function start() {
  started ??= (async () => {
    const imports = { "./bitwarden_wasm_internal_bg.js": sdk };
    const { instance } = await WebAssembly.instantiateStreaming(fetch("sdk.wasm"), imports);
    sdk.__wbg_set_wasm(instance.exports);
    sdk.init_sdk(sdk.LogLevel.Error);
  })();
  return started;
}

/** The apps use the same salt, so one passkey opens the vault everywhere. */
const salt = crypto.subtle.digest("SHA-256", utf8.encode("passwordless-login"));

/** HKDF-Expand to 32 bytes, as the apps stretch a passkey's PRF output. */
async function expand(prf, info) {
  const key = await crypto.subtle.importKey("raw", prf, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new Uint8Array([...utf8.encode(info), 1])));
}
const stretch = async (prf) => new Uint8Array([...(await expand(prf, "enc")), ...(await expand(prf, "mac"))]);

export class NoPrf extends Error {}

/** Makes a passkey. `options` come from the server. */
export async function createPasskey(options) {
  const made = await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: unb64(options.challenge),
      user: { ...options.user, id: unb64(options.user.id) },
      excludeCredentials: options.excludeCredentials.map((c) => ({ ...c, id: unb64(c.id) })),
      extensions: { prf: {} },
    },
  });
  if (!made.getClientExtensionResults().prf?.enabled) throw new NoPrf();
  const r = made.response;
  return {
    id: made.rawId,
    registration: {
      authenticatorData: b64url(r.getAuthenticatorData()),
      clientDataJSON: b64url(r.clientDataJSON),
      publicKey: b64url(r.getPublicKey()),
      publicKeyAlgorithm: r.getPublicKeyAlgorithm(),
    },
  };
}

/** Asks a passkey for its signature and its key. The key never goes to the server: the answer is built field by field. */
export async function touchPasskey(options, id) {
  const got = await navigator.credentials.get({
    publicKey: {
      challenge: unb64(options.challenge),
      rpId: options.rpId,
      timeout: options.timeout,
      userVerification: options.userVerification,
      allowCredentials: id ? [{ type: "public-key", id }] : [],
      extensions: { prf: { eval: { first: await salt } } },
    },
  });
  const prf = got.getClientExtensionResults().prf?.results?.first;
  if (!prf) throw new NoPrf();
  const r = got.response;
  return {
    key: await stretch(prf),
    answer: {
      id: got.id,
      rawId: b64url(got.rawId),
      type: got.type,
      extensions: {},
      response: {
        authenticatorData: b64url(r.authenticatorData),
        clientDataJSON: b64url(r.clientDataJSON),
        signature: b64url(r.signature),
        userHandle: b64url(r.userHandle),
      },
    },
  };
}

/** Wraps the vault key for one passkey, so that key rotation will not need the passkey. */
export function wrapFor(passkeyKey, vaultKey) {
  const secret = PureCrypto.make_public_key_encryption_private_key(PublicKeyEncryptionAlgorithm.RsaOaepSha1);
  const open = PureCrypto.derive_public_key_encryption_public_key(secret);
  return {
    encryptedUserKey: PureCrypto.encapsulate_key_unsigned(vaultKey, b64(open), UnsignedSharedKeyNamespace.PasskeyPrf),
    encryptedPublicKey: PureCrypto.wrap_public_key_encryption_public_key(open, unb64(vaultKey)),
    encryptedPrivateKey: PureCrypto.wrap_public_key_encryption_private_key(secret, passkeyKey),
  };
}

/** Opens the vault key with the passkey that just signed in. */
export function unwrap(option, passkeyKey) {
  const secret = PureCrypto.unwrap_public_key_encryption_private_key(option.EncryptedPrivateKey, passkeyKey);
  return PureCrypto.decapsulate_key_unsigned(option.EncryptedUserKey, secret, UnsignedSharedKeyNamespace.PasskeyPrf);
}

/** Seals the vault key to a device that asked to join. */
export const sealTo = (publicKey, vaultKey) =>
  PureCrypto.encapsulate_key_unsigned(vaultKey, publicKey, UnsignedSharedKeyNamespace.AuthRequest);

/**
 * Makes the keys of a new account.
 *
 * The SDK makes keys without a password only for organizations, and posts them itself. Its two requests
 * are answered here, on the page. The first holds the wrapped keys. The second would let an organization
 * recover the vault: it is dropped, along with the organization's key, which exists only for this call.
 */
export async function makeAccount(userId) {
  const rsa = { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-1" };
  const { publicKey } = await crypto.subtle.generateKey(rsa, false, ["encrypt", "decrypt"]);
  const nowhere = `${location.origin}/answered-on-this-page`;
  const settings = { apiUrl: nowhere, identityUrl: nowhere };
  const noToken = { get_access_token: async () => undefined };
  const client = new sdk.PasswordManagerClient(noToken, settings, new sdk.ManagedSettingsClient());

  const send = window.fetch;
  let posted;
  window.fetch = async (request, init) => {
    const r = new Request(request, init);
    if (!r.url.startsWith(nowhere)) return send(request, init);
    if (r.url.endsWith("/accounts/keys")) posted = await r.json();
    // the SDK reads the address back, which a made-up response lacks
    return Object.defineProperty(Response.json({}), "url", { value: r.url });
  };
  try {
    const made = await client.auth().registration().post_keys_for_tde_registration({
      org_id: crypto.randomUUID(),
      org_public_key: b64(await crypto.subtle.exportKey("spki", publicKey)),
      user_id: userId,
      device_identifier: crypto.randomUUID(),
      trust_device: false,
    });
    return { vaultKey: made.user_key, keys: { userKeyId: posted.userKeyId, accountKeys: posted.accountKeys } };
  } finally {
    window.fetch = send;
  }
}

let words;
/** Five words that both devices compute from the asking device's key. Equal words: nobody swapped the key. */
export async function phrase(email, publicKey) {
  words ??= fetch("words.txt").then(async (r) => (await r.text()).trim().split("\n"));
  const list = await words;
  let n = (await expand(unb64(publicKey), email)).reduce((n, b) => (n << 8n) | BigInt(b), 0n);
  const out = [];
  for (let i = 0; i < 5; i++) {
    out.push(list[Number(n % BigInt(list.length))]);
    n /= BigInt(list.length);
  }
  return out.join("-");
}
