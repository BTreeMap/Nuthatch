import { memo, useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Empty } from "#kit/Animal.tsx";
import { CopyIcon } from "#kit/Copy.tsx";
import { Unread } from "#kit/Unread.tsx";
import { Unroll } from "#kit/Unroll.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { nuthatch } from "../face.tsx";
import { keepTyped, typed } from "../route.ts";
import { Long } from "../ui/Long.tsx";
import { Page } from "../ui/Page.tsx";
import { find, type Entry } from "./entries.ts";
import { EntryTile } from "./EntryTile.tsx";
import { passwordOf } from "./opened.ts";
import { ALL, FAVORITES } from "./source.ts";

// Not on phone: keyboard would cover list.
const ready = (field: HTMLInputElement | null) => {
    if (matchMedia("(pointer: fine)").matches) field?.focus({ preventScroll: true });
};

export function VaultPage() {
    const favorites = useAnswer(FAVORITES);
    const all = useAnswer(ALL);
    const [query, setQuery] = useState(typed);
    const search = (text: string) => {
        setQuery(text);
        keepTyped(text);
    };
    const isSearching = query.trim() !== "";
    const found = useMemo(() => all.value && find(all.value, query), [all.value, query]);
    const first = isSearching ? [] : favorites.value;
    return (
        <Page up="#">
            <label className="field first">
                <Search size={20} aria-hidden />
                <input ref={ready} type="search" aria-label="Search" placeholder="Search" autoComplete="off" autoCapitalize="none" spellCheck={false} value={query} onChange={(e) => search(e.target.value)} />
            </label>
            {favorites.tag === "failed" ? <Lost answer={favorites} /> : !first && <Unroll ready={false} />}
            {first && first.length > 0 && (
                <section className="group">
                    <h2>Favorites</h2>
                    <Rows entries={first} />
                </section>
            )}
            {all.tag === "failed" ? (
                <Lost answer={all} />
            ) : (
                <section className="group">
                    {first && first.length > 0 && <h2>All items</h2>}
                    <Unroll ready={found !== undefined}>
                        {found?.length === 0 && <Empty face={nuthatch}>{isSearching ? "Nothing found" : "Your vault is empty"}</Empty>}
                        {found && <Rows entries={found} />}
                    </Unroll>
                </section>
            )}
        </Page>
    );
}

const Lost = ({ answer }: { answer: { error: string; busy: boolean } }) => (
    <Unread face={nuthatch} busy={answer.busy}>
        {answer.error}
    </Unread>
);

const Rows = ({ entries }: { entries: readonly Entry[] }) => <Long items={entries}>{(entry) => <Row key={entry.id} entry={entry} />}</Long>;

const Row = memo(function Row({ entry }: { entry: Entry }) {
    const { id, name, sub, unreadable, archived, hasPassword } = entry;
    return (
        <li className={archived ? "row off" : "row"}>
            <EntryTile entry={entry} />
            <a href={`#vault/${id}`} className="what">
                <span className={unreadable ? "cut warn" : "cut"}>{name}</span>
                <span className="soft small cut">{archived ? `Archived, ${sub}` : sub}</span>
            </a>
            {hasPassword && (
                <span className="ends">
                    <CopyIcon text={() => passwordOf(entry)} label={`Copy password for ${name}`} />
                </span>
            )}
        </li>
    );
});
