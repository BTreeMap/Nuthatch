import type { Folder } from "@bitwarden/sdk-internal";
import { inSlices } from "../lib/slices.ts";
import type { Item } from "./item.ts";
import type { Opener, Sealed } from "./open.ts";

// Server's and keys' business. Everything else goes out, known or not.
const ASIDE = ["key", "attachments", "attachmentDecryptionFailures", "permissions", "edit", "viewPassword", "organizationUseTotp", "localData", "partial"];

// As Bitwarden's apps export and import it.
export function exported(item: Item): object {
    const out: Record<string, unknown> = Object.fromEntries(Object.entries(item).filter(([name]) => !ASIDE.includes(name)));
    const { fingerprint, ...ssh } = (item.sshKey ?? {}) as { fingerprint?: unknown };
    if (fingerprint) out.sshKey = { ...ssh, keyFingerprint: fingerprint }; // SDK's own name for it
    return { ...out, organizationId: null, collectionIds: null };
}

// SDK can export too, but silently drops bank accounts, licenses, passports, unreadable items.
export async function gather(keys: Opener, sealed: readonly Sealed[], folders: readonly Folder[]): Promise<{ text: string; unreadable: number }> {
    const opened = await inSlices(sealed, (each) => keys.open(each).catch(() => null), () => keys.check());
    const items = opened.filter((item) => item !== null).map(exported);
    const named = folders.map(keys.folder).map(({ id, name }) => ({ id, name }));
    return { text: JSON.stringify({ encrypted: false, folders: named, items }, null, 2), unreadable: opened.length - items.length };
}
