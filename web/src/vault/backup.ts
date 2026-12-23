import { read } from "../api.ts";
import { save } from "../lib/save.ts";
import { opener } from "../session.ts";
import { gather, type Folder } from "./export.ts";
import { current } from "./source.ts";

export interface Backup {
    readonly file: string;
    // Vault as of then. Read before contents, so equal later means nothing changed.
    readonly revision: number;
    // Format has no place for them.
    readonly attachments: number;
    // Items not in file, or not in full.
    readonly lacking: readonly string[];
}

export async function backUp(password: string): Promise<Backup> {
    const keys = opener();
    const { revision, sealed } = await current(keys);
    const [all, folders] = await Promise.all([sealed, read<{ data: Folder[] }>("api/folders")]);
    const { text, lacking } = await gather(keys, all, folders.data);
    const file = `nuthatch-${new Date().toLocaleDateString("sv")}.json`; // Swedish: 2026-12-23
    save(file, await keys.protect(text, password));
    return { file, revision, attachments: all.flatMap(({ attachments }) => attachments ?? []).length, lacking };
}
