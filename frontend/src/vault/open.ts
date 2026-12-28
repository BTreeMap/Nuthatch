import type { AttachmentView, Cipher, Folder, PasswordManagerClient } from "@bitwarden/sdk-internal";
import type { Sdk } from "../keys.ts";
import type { AccountKey, Passkey } from "../lib/accountKey.ts";
import { seal } from "../lib/backup.ts";
import { isEmpty, show, type Item } from "./item.ts";

// Item as server has it. Only SDK opens it, and only as a whole.
export interface Sealed {
    readonly id: string;
    readonly type: number;
    readonly favorite: boolean;
    readonly deletedDate?: string | null;
    readonly archivedDate?: string | null;
    readonly attachments?: readonly unknown[] | null;
    readonly [member: string]: unknown;
}

// One by one: bad item keeps no other shut.
export class Opener {
    private readonly pure: Sdk["PureCrypto"];
    private readonly client: PasswordManagerClient;
    private readonly account: AccountKey;
    private isClosed = false;

    constructor(sdk: Sdk, client: PasswordManagerClient, account: AccountKey) {
        this.pure = sdk.PureCrypto;
        this.client = client;
        this.account = account;
    }

    async open(sealed: Sealed): Promise<Item> {
        const item = (await this.client.vault().ciphers().decrypt(sealed as unknown as Cipher)) as unknown as Item;
        // What SDK does not recognize, such as a later format, it opens as an item without contents.
        if (!item.name && isEmpty(show(item))) throw new Error("Nothing of this item could be read.");
        return item;
    }

    file = (sealed: Sealed, file: AttachmentView, contents: Uint8Array) =>
        this.client.vault().attachments().decrypt_buffer(sealed as unknown as Cipher, file, contents) as Uint8Array<ArrayBuffer>;

    folder = (sealed: Folder) => this.client.vault().folders().decrypt(sealed);

    // Code now, and seconds each code lasts.
    code(key: string, now: number): { code: string; period: number } {
        return this.client.vault().totp().generate_totp(key, now);
    }

    seal = (content: string, passkeys: readonly Passkey[]) => seal(this.pure, this.account, passkeys, content);

    // For long work: throws once keys gone.
    check(): void {
        if (this.isClosed) throw new Error("You are signed out");
    }

    // SDK forgets vault key.
    close(): void {
        this.isClosed = true;
        this.client.free();
    }
}
