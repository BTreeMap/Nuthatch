import { UNREADABLE, type Item, type Text } from "./item.ts";
import type { Sealed } from "./open.ts";

// Line of list. No secret kept: item is opened again when someone looks.
export interface Entry {
    readonly id: string;
    readonly type: number;
    readonly name: string;
    // Whole item or its name not readable.
    readonly unreadable: boolean;
    readonly sub: string;
    // Login's website without `www`. Gives tile its tone.
    readonly site?: string;
    readonly favorite: boolean;
    readonly archived: boolean;
    readonly hasPassword: boolean;
    // Search looks here.
    readonly words: string;
    readonly sealed: Sealed;
}

export const KINDS: Record<number, string> = { 1: "Login", 2: "Note", 3: "Card", 4: "Identity", 5: "SSH key", 6: "Bank account", 7: "Driver’s license", 8: "Passport" };

const text = (value: unknown): string => (typeof value === "string" ? value : "");

export function siteOf(address: string): string | undefined {
    try {
        const { protocol, hostname } = new URL(address.includes("://") ? address : `https://${address}`);
        return protocol.startsWith("http") && hostname ? hostname.replace(/^www\./, "") : undefined;
    } catch {
        return undefined;
    }
}

// "Zurich" finds "Zürich".
const plain = (words: string) => words.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase();

export function entryOf(sealed: Sealed, item: Item | null): Entry {
    const { login, card, identity, bankAccount } = (item ?? {}) as Record<string, Record<string, unknown> | null | undefined>;
    const addresses = ((login?.uris ?? []) as { uri?: Text }[]).map(({ uri }) => text(uri)).filter(Boolean);
    const site = addresses.map(siteOf).find(Boolean);
    const last = text(card?.number).slice(-4);
    const sub =
        text(login?.username) ||
        site ||
        [text(card?.brand), last && `•••• ${last}`].filter(Boolean).join(" ") ||
        [text(identity?.firstName), text(identity?.lastName)].filter(Boolean).join(" ") ||
        text(bankAccount?.bankName) ||
        (KINDS[sealed.type] ?? "Item");
    const name = text(item?.name);
    return {
        id: sealed.id,
        type: sealed.type,
        name: name || (item && item.name !== UNREADABLE ? "No name" : "Not readable"),
        unreadable: !item || item.name === UNREADABLE,
        sub,
        site,
        favorite: sealed.favorite,
        archived: Boolean(sealed.archivedDate),
        hasPassword: Boolean(login?.password),
        words: plain([name, text(login?.username), ...addresses, text(identity?.email), sub].join(" ")),
        sealed,
    };
}

const byName = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

// A to Z, unreadable last.
export const sorted = (entries: readonly Entry[]): readonly Entry[] =>
    [...entries].sort((a, b) => Number(a.unreadable) - Number(b.unreadable) || byName.compare(a.name, b.name) || byName.compare(a.sub, b.sub));

// Every word of query, any order.
export function find(entries: readonly Entry[], query: string): readonly Entry[] {
    const words = plain(query).split(/\s+/).filter(Boolean);
    return words.length ? entries.filter((entry) => words.every((word) => entry.words.includes(word))) : entries;
}
