import { inSlices } from "../lib/slices.ts";
import { isDamaged, type Item } from "./item.ts";
import type { Opener, Sealed } from "./open.ts";

export interface Folder {
    readonly id: string;
    readonly name: string;
}

// Server's and keys' business. Everything else goes out, known here or not.
const ASIDE = ["object", "key", "data", "attachments", "permissions", "edit", "viewPassword", "organizationUseTotp", "localData", "partial"];

// An item in the form Bitwarden's apps export and import.
export function exported(item: Item): object {
    const out: Record<string, unknown> = Object.fromEntries(Object.entries(item).filter(([name]) => !ASIDE.includes(name)));
    const { fingerprint, ...ssh } = (item.sshKey ?? {}) as { fingerprint?: unknown };
    if (fingerprint) out.sshKey = { ...ssh, keyFingerprint: fingerprint }; // SDK's own name for it
    return { ...out, organizationId: null, collectionIds: null };
}

// SDK can export too, but drops bank accounts, licenses, passports and damaged items without a word.
export async function gather(keys: Opener, sealed: readonly Sealed[], folders: readonly Folder[]): Promise<{ text: string; lacking: string[] }> {
    const lacking: string[] = [];
    const items = await inSlices(
        sealed,
        async (each) => {
            const item = await keys.open(each).catch(() => null);
            if (!item || isDamaged(item)) lacking.push(typeof item?.name === "string" ? item.name : "Not readable");
            return item && exported(item);
        },
        () => keys.check(),
    );
    const named = folders.map(({ id, name }) => ({ id, name: keys.text(name) }));
    return { text: JSON.stringify({ encrypted: false, folders: named, items: items.filter(Boolean) }, null, 2), lacking };
}
