import { readFileSync } from "node:fs";
import type { CipherView } from "@bitwarden/sdk-internal";
import * as accountKey from "../lib/accountKey.ts";
import { unb64 } from "../lib/bytes.ts";
import * as keys from "../keys.ts";
import { Opener, type Sealed } from "./open.ts";

// For tests: SDK from disk, an account, sealed items.
const files = new URL("../../node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg", import.meta.url);
Object.assign(globalThis, { location: { origin: "https://vault.example.org" } });
const glue = await import(`${files}.js`);
const { instance } = await WebAssembly.instantiate(readFileSync(new URL(`${files}.wasm`)), { "./bitwarden_wasm_internal_bg.js": glue });
glue.__wbg_set_wasm(instance.exports);
glue.init_sdk(glue.LogLevel.Error);
export const sdk: keys.Sdk = glue;
const { PureCrypto } = sdk;

const user = { id: crypto.randomUUID(), email: "joe@example.org" };
export const account = await keys.makeAccount(sdk, user.id);
const client = await keys.unlock(sdk, user, account.vaultKey, account.keys.accountKeys);
const prf = crypto.getRandomValues(new Uint8Array(32));
const { wrappedAccountKey } = await accountKey.create(prf, new Uint8Array(16));
export const opener = new Opener(sdk, account.vaultKey, client, accountKey.open(prf, wrappedAccountKey));

// Sealed whole, as apps do now, and as server sends it.
export async function whole(content: object): Promise<Sealed> {
    const now = new Date().toISOString();
    const view = { id: crypto.randomUUID(), collectionIds: [], name: "Shop", type: 1, favorite: false, reprompt: 0, organizationUseTotp: true, edit: true, viewPassword: true, creationDate: now, revisionDate: now, ...content };
    const { cipher } = await client.vault().ciphers().encrypt(view as unknown as CipherView);
    return JSON.parse(JSON.stringify({ object: "cipherDetails", name: null, login: null, notes: null, fields: null, deletedDate: null, attachments: null, ...cipher }));
}

// Sealed by member, as older apps did.
export const itemKey = PureCrypto.make_aes256_cbc_hmac_key() as string;
export const seal = (text: string, key = unb64(itemKey)) => PureCrypto.symmetric_encrypt_string(text, key);
export const byMember = (content: object): Sealed => ({ id: "i", type: 1, favorite: false, key: PureCrypto.wrap_symmetric_key(unb64(itemKey), unb64(account.vaultKey)), name: seal("Shop"), data: null, ...content });
