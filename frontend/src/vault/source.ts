import { answers, type Source } from "noiseless";
import { read } from "../api.ts";
import { inSlices } from "../lib/slices.ts";
import { opener } from "../session.ts";
import { entryOf, sorted, type Entry } from "./entries.ts";
import type { Opener, Sealed } from "./open.ts";

type Entries = readonly Entry[];

// Vault as last read, without trash. Opened once, until it changes or keys go.
interface Held {
    readonly revision: number;
    readonly sealed: Promise<readonly Sealed[]>;
    favorites?: Promise<Entries>;
    all?: Promise<Entries>;
}

const held = new WeakMap<Opener, Held>();

// When the vault last changed. Unchanged: not sent again.
export const REVISION: Source<number> = {
    key: "vault:revision",
    read: (signal) => read("api/accounts/revision-date", signal),
};

export async function current(keys: Opener): Promise<Held> {
    const revision = await answers.get(REVISION);
    const known = held.get(keys);
    if (known?.revision === revision) return known;
    const sealed = read<{ data: Sealed[] }>("api/ciphers").then(({ data }) => data.filter((each) => !each.deletedDate));
    const now: Held = { revision, sealed };
    held.set(keys, now);
    sealed.catch(() => held.get(keys) === now && held.delete(keys));
    return now;
}

const enter = async (keys: Opener, sealed: Sealed) => entryOf(sealed, await keys.open(sealed).catch(() => null));

const openAll = async (keys: Opener, sealed: readonly Sealed[]): Promise<Entries> => sorted(await inSlices(sealed, (each) => enter(keys, each), () => keys.check()));

export const ALL: Source<Entries> = {
    key: "vault:all",
    read: async () => {
        const keys = opener();
        const now = await current(keys);
        return (now.all ??= now.sealed.then((sealed) => openAll(keys, sealed)));
    },
};

// Few, and marked outside the seal. So they show long before a large vault is open.
export const FAVORITES: Source<Entries> = {
    key: "vault:favorites",
    read: async () => {
        const keys = opener();
        const now = await current(keys);
        return (now.favorites ??= now.sealed.then((sealed) => openAll(keys, sealed.filter(({ favorite }) => favorite))));
    },
};

// Null: vault has none with this ID.
export const entry = (id: string): Source<Entry | null> => ({
    key: `vault:entry:${id}`,
    read: async () => {
        const keys = opener();
        const sealed = (await (await current(keys)).sealed).find((each) => each.id === id);
        return sealed ? enter(keys, sealed) : null;
    },
});
