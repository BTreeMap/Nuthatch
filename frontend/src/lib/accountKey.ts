import { b64, b64url, unb64, utf8, type Bytes } from "./bytes.ts";

// Nuthatch's own keys, for what has to open without Bitwarden's, or without server. Definition: docs/operations.md, Keys of a backup.
// Permanent: names, HKDF-SHA-512, AES-256 key wrap ("1.").
const { subtle } = crypto;

const hkdf = (name: string, data: Bytes = new Uint8Array()) => ({ name: "HKDF", hash: "SHA-512", salt: new Uint8Array(), info: new Uint8Array([...utf8.encode(name), 0, ...data]) });

const parent = (secret: Bytes) => subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"]);

// Leads neither back nor to child of another name.
export const child = async (key: CryptoKey, name: string, data?: Bytes, length = 64): Promise<Bytes> => new Uint8Array(await subtle.deriveBits(hkdf(name, data), key, length * 8));

// Child too, to wrap with. Takes no nonce, so none can repeat.
const wrapping = (key: CryptoKey, name: string, data?: Bytes) => subtle.deriveKey(hkdf(name, data), key, { name: "AES-KW", length: 256 }, false, ["wrapKey", "unwrapKey"]);

// Browser wraps only keys, so secret goes as one.
const AS_KEY = { name: "HMAC", hash: "SHA-512" };

async function wrap(key: CryptoKey, secret: Bytes): Promise<string> {
    const wrapped = await subtle.wrapKey("raw", await subtle.importKey("raw", secret, AS_KEY, true, ["sign"]), key, "AES-KW");
    return `1.${b64(wrapped)}`;
}

function bytesOf(wrapped: string): Bytes {
    if (!wrapped.startsWith("1.")) throw new Error("Unknown kind of key");
    return unb64(wrapped.slice(2));
}

// Fails with wrong key and with changed text. Script cannot read what comes out.
const unwrap = async (key: CryptoKey, wrapped: string) => subtle.unwrapKey("raw", bytesOf(wrapped), key, "AES-KW", "HKDF", false, ["deriveBits", "deriveKey"]);

async function reveal(key: CryptoKey, wrapped: string): Promise<Bytes> {
    const secret = await subtle.unwrapKey("raw", bytesOf(wrapped), key, "AES-KW", AS_KEY, true, ["sign"]);
    return new Uint8Array(await subtle.exportKey("raw", secret));
}

// Passkey gives two keys. This one opens account key.
const unlockKey = async (prf: Bytes) => wrapping(await parent(prf), "nuthatch unlock v1");

// This one opens slots. Account key opens it, so it must never lead to account key or to `unlockKey`.
const slotKey = async (prf: Bytes) => child(await parent(prf), "nuthatch slots v1");

// Server keeps both with passkey.
export interface Wrapped {
    readonly wrappedAccountKey: string;
    readonly wrappedSlotKey: string;
}

async function wrapBoth(account: Bytes, prf: Bytes, id: Bytes): Promise<Wrapped> {
    return {
        wrappedAccountKey: await wrap(await unlockKey(prf), account),
        wrappedSlotKey: await wrap(await wrapping(await parent(account), "slots v1", id), await slotKey(prf)),
    };
}

// Once per account: this key never changes. First passkey's secret is in it, in case browser's random source is broken.
export async function create(prf: Bytes, id: Bytes): Promise<Wrapped> {
    const random = crypto.getRandomValues(new Uint8Array(64));
    return wrapBoth(await child(await parent(new Uint8Array([...random, ...prf])), "nuthatch account v1"), prf, id);
}

// What account key is used for. New use = new name, and no passkey has to be there for it.
export type Use = "backup v1";

export interface Passkey {
    readonly credentialId: string;
    readonly wrappedSlotKey: string;
}

// Of who is signed in. Opened for each use, not kept open.
export class AccountKey {
    private readonly unlock: Promise<CryptoKey>;
    private readonly wrapped: string;

    constructor(unlock: Promise<CryptoKey>, wrapped: string) {
        this.unlock = unlock;
        this.wrapped = wrapped;
    }

    private open = async () => unwrap(await this.unlock, this.wrapped);

    // 32 bytes, new each time. `content` they are for is in them, in case browser's random source is broken.
    draw = async (content: Bytes) => child(await this.open(), "random v1", new Uint8Array([...crypto.getRandomValues(new Uint8Array(32)), ...content]), 32);

    // Of one thing, such as a file: `random` is new for each, so its key opens no other.
    key = async (use: Use, random: Bytes) => parent(await child(await this.open(), use, random));

    // That key for each passkey, by its ID. Passkey alone opens it (`openSlot`).
    async slots(use: Use, random: Bytes, passkeys: readonly Passkey[]): Promise<Record<string, string>> {
        const account = await this.open();
        const key = await child(account, use, random);
        const slots: Record<string, string> = {};
        for (const { credentialId, wrappedSlotKey } of passkeys) {
            const id = unb64(credentialId);
            const passkey = await unwrap(await wrapping(account, "slots v1", id), wrappedSlotKey);
            slots[b64url(id)] = await wrap(await wrapping(passkey, use), key);
        }
        return slots;
    }

    wrapFor = async (prf: Bytes, id: Bytes) => wrapBoth(await reveal(await this.unlock, this.wrapped), prf, id);
}

// At once: sign-in does not wait for it.
export const open = (prf: Bytes, wrapped: string) => new AccountKey(unlockKey(prf), wrapped);

export const openSlot = async (prf: Bytes, use: Use, slot: string) => unwrap(await wrapping(await parent(await slotKey(prf)), use), slot);
