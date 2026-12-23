import type { Cipher, PasswordManagerClient } from "@bitwarden/sdk-internal";
import type { Sdk } from "../keys.ts";
import { unb64 } from "../lib/bytes.ts";
import { protect } from "../lib/protect.ts";
import { isEmpty, show, UNREADABLE, type Attachment, type Item, type Text } from "./item.ts";

// Item as server sends it.
export interface Sealed {
    readonly id: string;
    readonly type: number;
    readonly key?: string | null;
    readonly data?: string | null;
    readonly favorite: boolean;
    readonly deletedDate?: string | null;
    readonly archivedDate?: string | null;
    readonly attachments?: readonly SealedFile[] | null;
    readonly [member: string]: unknown;
}

interface SealedFile {
    readonly id: string;
    readonly key?: string | null;
    readonly fileName: string;
    readonly sizeName: string;
}

// Bitwarden's encrypted string: kind, then Base64 parts.
const ENCRYPTED = /^[0-7]\.[\w+/=|-]+$/;

// Opens items with vault key, one by one: bad one keeps no other shut.
export class Opener {
    private readonly pure: Sdk["PureCrypto"];
    private readonly vaultKey: Uint8Array;
    private readonly client: PasswordManagerClient;
    private isClosed = false;

    constructor(sdk: Sdk, vaultKey: string, client: PasswordManagerClient) {
        this.pure = sdk.PureCrypto;
        this.vaultKey = unb64(vaultKey);
        this.client = client;
    }

    // Apps seal item whole (`data`), older apps each member. Fails if nothing is readable.
    async open(sealed: Sealed): Promise<Item> {
        const key = this.keyOf(sealed);
        const members =
            typeof sealed.data === "string"
                ? await this.client.vault().ciphers().decrypt(sealed as unknown as Cipher)
                : (this.readable({ ...sealed, key: null }, key) as Item);
        const attachments = (sealed.attachments ?? []).map(({ id, sizeName, fileName }): Attachment => ({ id, sizeName, fileName: this.readable(fileName, key) as Text }));
        // SDK adds item's own key. Nobody needs it.
        const item = { ...members, key: null, attachments } as unknown as Item;
        // SDK calls item empty if it does not know its form.
        if (!item.name && isEmpty(show(item)) && attachments.length === 0) throw new Error("Nothing of this item could be read.");
        return item;
    }

    // Code now, and seconds each code lasts.
    code(key: string, now: number): { code: string; period: number } {
        return this.client.vault().totp().generate_totp(key, now);
    }

    text = (sealed: string) => this.readable(sealed, this.vaultKey) as Text;

    protect = (text: string, password: string) => protect(this.pure, text, password);

    // For long work: throws once keys gone.
    check(): void {
        if (this.isClosed) throw new Error("You are signed out.");
    }

    // SDK forgets vault key.
    close(): void {
        this.isClosed = true;
        this.vaultKey.fill(0);
        this.client.free();
    }

    file(sealed: Sealed, id: string, contents: Uint8Array): Uint8Array<ArrayBuffer> {
        const file = sealed.attachments?.find((each) => each.id === id);
        const key = this.keyOf(sealed);
        const own = file?.key ? this.pure.unwrap_symmetric_key(file.key, key) : key;
        return this.pure.symmetric_decrypt_filedata(contents, own) as Uint8Array<ArrayBuffer>;
    }

    private keyOf({ key }: Sealed): Uint8Array {
        return key ? this.pure.unwrap_symmetric_key(key, this.vaultKey) : this.vaultKey;
    }

    // Same value, every encrypted text opened.
    private readable(value: unknown, key: Uint8Array): unknown {
        if (typeof value === "string" && ENCRYPTED.test(value)) {
            try {
                return this.pure.symmetric_decrypt_string(value, key);
            } catch {
                return UNREADABLE;
            }
        }
        if (Array.isArray(value)) return value.map((each) => this.readable(each, key));
        if (typeof value === "object" && value) return Object.fromEntries(Object.entries(value).map(([name, each]) => [name, this.readable(each, key)]));
        return value;
    }
}

