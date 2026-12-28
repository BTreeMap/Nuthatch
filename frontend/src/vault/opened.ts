import type { AttachmentView } from "@bitwarden/sdk-internal";
import type { Source } from "noiseless";
import { download, read } from "../api.ts";
import { save } from "../lib/save.ts";
import { opener } from "../session.ts";
import type { Entry } from "./entries.ts";
import { filesOf, show, type Item, type Shown } from "./item.ts";

export interface Opened extends Shown {
    readonly username?: string;
    readonly password?: string;
    readonly attachments: readonly AttachmentView[];
}

const text = (value: unknown) => (typeof value === "string" && value ? value : undefined);
const loginOf = (item: Item) => (item.login ?? {}) as { username?: unknown; password?: unknown };

// Opened when someone looks. Same entry, same answer.
export const opened = (entry: Entry): Source<Opened> => ({
    key: `item:${entry.id}:${entry.sealed.revisionDate as string}`,
    read: async () => {
        const item = await opener().open(entry.sealed);
        const { username, password } = loginOf(item);
        return { ...show(item), username: text(username), password: text(password), attachments: filesOf(item) };
    },
    lasting: true,
});

export async function passwordOf({ sealed }: Entry): Promise<string> {
    return text(loginOf(await opener().open(sealed)).password) ?? Promise.reject(new Error("This password could not be read."));
}

export async function saveFile({ id, sealed }: Entry, file: AttachmentView): Promise<void> {
    const { url } = await read<{ url: string }>(`api/ciphers/${id}/attachment/${file.id}`);
    const contents = opener().file(sealed, file, await download(url));
    save(file.fileName ?? "attachment", contents);
}
