import type { Sdk } from "../keys.ts";
import { child, openSlot, type AccountKey, type Passkey, type Use } from "./accountKey.ts";
import { b64, b64url, expand, unb64, utf8, type Bytes } from "./bytes.ts";

// Bitwarden's password-protected export: https://bitwarden.com/help/encrypted-export
// Nobody chooses password: it comes from file's own key. Account key gives that one, slot of a passkey too. Apps skip `nuthatch`.
const USE: Use = "backup v1";

type Pure = Sdk["PureCrypto"];

export interface Backup {
    readonly salt: string;
    readonly kdfIterations: number;
    readonly data: string;
    readonly nuthatch: { readonly random: string; readonly [USE]: Readonly<Record<string, string>> };
}

const ITERATIONS = 600_000;

// 32 symbols, 5 bits each. No 0, 1, l, o: people may have to type it.
const SYMBOLS = "23456789abcdefghijkmnpqrstuvwxyz";

const passwordFor = async (key: CryptoKey, salt: string): Promise<string> => Array.from(await child(key, "password", unb64(salt)), (b) => SYMBOLS[b & 31]).join("");

// Content too: with broken random source other content still gets other salt, so other password. And salt proves who wrote it.
async function saltFor(key: CryptoKey, random: Bytes, content: string): Promise<string> {
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", utf8.encode(content)));
    return b64(await child(key, "salt", new Uint8Array([...random, ...hash]), 16));
}

// As in Bitwarden's SDK.
async function contentKey(password: string, salt: string, iterations: number): Promise<Bytes> {
    const secret = await crypto.subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: utf8.encode(salt), iterations }, secret, 256));
    return new Uint8Array([...(await expand(bits, "enc")), ...(await expand(bits, "mac"))]);
}

export async function seal({ symmetric_encrypt_string: encrypt }: Pure, account: AccountKey, passkeys: readonly Passkey[], content: string): Promise<{ file: string; password: string }> {
    const random = crypto.getRandomValues(new Uint8Array(32));
    const key = await account.key(USE, random);
    const salt = await saltFor(key, random, content);
    const password = await passwordFor(key, salt);
    const secret = await contentKey(password, salt, ITERATIONS);
    const file = {
        encrypted: true,
        passwordProtected: true,
        salt,
        kdfType: 0, // PBKDF2
        kdfIterations: ITERATIONS,
        encKeyValidation_DO_NOT_EDIT: encrypt(crypto.randomUUID(), secret),
        data: encrypt(content, secret),
        nuthatch: { random: b64(random), [USE]: await account.slots(USE, random, passkeys) },
    };
    return { file: JSON.stringify(file), password };
}

export const passkeysOf = (file: Backup): Bytes[] => Object.keys(file.nuthatch[USE]).map(unb64);

export function read(contents: string): Backup {
    try {
        const file = JSON.parse(contents);
        if (passkeysOf(file).length) return file;
    } catch {
        // said below
    }
    throw new Error("Not a Nuthatch backup");
}

// Null: does not open file, or file is not as account wrote it. Whoever was given password can seal other content with it.
async function passwordBy({ symmetric_decrypt_string: decrypt }: Pure, { salt, kdfIterations, data, nuthatch }: Backup, open: () => Promise<CryptoKey>): Promise<string | null> {
    try {
        const key = await open();
        const password = await passwordFor(key, salt);
        const content = decrypt(data, await contentKey(password, salt, kdfIterations));
        return salt === (await saltFor(key, unb64(nuthatch.random), content)) ? password : null;
    } catch {
        return null;
    }
}

// Null: another account's.
export const passwordByAccount = (pure: Pure, file: Backup, account: AccountKey) => passwordBy(pure, file, () => account.key(USE, unb64(file.nuthatch.random)));

// Null: file is damaged, or does not list this passkey.
export const passwordByPasskey = (pure: Pure, file: Backup, prf: Bytes, id: Bytes) => passwordBy(pure, file, () => openSlot(prf, USE, file.nuthatch[USE][b64url(id)]));
