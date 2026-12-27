import { read } from "../api.ts";
import type { Passkey } from "../lib/accountKey.ts";
import { save } from "../lib/save.ts";
import { opener } from "../session.ts";
import { gather, type Folder } from "./export.ts";
import { current } from "./source.ts";

export interface Made {
    readonly name: string;
    readonly password: string;
    // Read before contents: equal later means nothing changed.
    readonly revision: number;
    // When newest passkey that opens it was added.
    readonly newest: string;
    // Format has no place for them.
    readonly attachments: number;
    // Not in file, or not in full.
    readonly lacking: readonly string[];
}

export async function backUp(): Promise<Made> {
    const keys = opener();
    const { revision, sealed } = await current(keys);
    const [all, folders, passkeys] = await Promise.all([
        sealed,
        read<{ data: Folder[] }>("api/folders"),
        read<{ data: (Passkey & { creationDate: string })[] }>("api/webauthn"),
    ]);
    const { text, lacking } = await gather(keys, all, folders.data);
    const { file, password } = await keys.seal(text, passkeys.data);
    const name = `nuthatch-${new Date().toLocaleDateString("sv")}.json`; // Swedish: 2026-12-23
    save(name, file);
    const newest = passkeys.data.map(({ creationDate }) => creationDate).sort().at(-1) ?? "";
    return { name, password, revision, newest, attachments: all.flatMap(({ attachments }) => attachments ?? []).length, lacking };
}
