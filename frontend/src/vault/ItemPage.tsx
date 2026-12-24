import { Download, File, Fingerprint } from "lucide-react";
import { Empty } from "#kit/Animal.tsx";
import { IconButton } from "#kit/Button.tsx";
import { CopyButton } from "#kit/Copy.tsx";
import { InPlace } from "#kit/InPlace.tsx";
import { Tile } from "#kit/Tile.tsx";
import { Unread } from "#kit/Unread.tsx";
import { Unroll } from "#kit/Unroll.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { day } from "#kit/words.ts";
import { nuthatch } from "../face.tsx";
import { Page } from "../ui/Page.tsx";
import { useAction } from "../ui/useAction.ts";
import type { Entry } from "./entries.ts";
import { EntryTile } from "./EntryTile.tsx";
import { FactRow } from "./FactRow.tsx";
import { isEmpty, UNREADABLE, type Attachment } from "./item.ts";
import { opened, saveFile, type Opened } from "./opened.ts";
import { entry } from "./source.ts";

export function ItemPage({ id }: { id: string }) {
    const answer = useAnswer(entry(id));
    const { value: item } = answer;
    return (
        <Page up="#vault">
            {item && <Shown key={id} entry={item} />}
            {item === null && <Empty face={nuthatch}>This item does not exist</Empty>}
            {answer.tag === "failed" && (
                <Unread face={nuthatch} busy={answer.busy}>
                    {answer.error}
                </Unread>
            )}
            {answer.tag === "waiting" && <Unroll ready={false} />}
        </Page>
    );
}

function Shown({ entry }: { entry: Entry }) {
    const { name, sub } = entry;
    const { value: item, error } = useAnswer(opened(entry));
    return (
        <>
            <section className="head">
                <div>
                    <EntryTile entry={entry} large />
                    <div className="grow">
                        <h1 className="cut">{name}</h1>
                        <p className="soft cut">{sub}</p>
                    </div>
                </div>
                {item && (item.password || item.username) && (
                    <div className="line">
                        {item.password && <CopyButton text={item.password}>Copy password</CopyButton>}
                        {item.username && (
                            <CopyButton text={item.username} kind={item.password ? "" : "main"}>
                                {item.password ? "Username" : "Copy username"}
                            </CopyButton>
                        )}
                    </div>
                )}
            </section>
            {error ? <Empty face={nuthatch}>This item cannot be read here. Try a Bitwarden app.</Empty> : <Unroll ready={item !== undefined}>{item && <Content entry={entry} item={item} />}</Unroll>}
        </>
    );
}

function Content({ entry, item }: { entry: Entry; item: Opened }) {
    const { facts, passkeys, old, attachments } = item;
    if (isEmpty(item) && attachments.length === 0) return <p className="soft">This item is empty.</p>;
    return (
        <div className="shelves">
            {(facts.length > 0 || passkeys.length > 0) && (
                <dl className="paper facts">
                    {facts.map((fact, i) => (
                        <FactRow key={i} fact={fact} />
                    ))}
                    {passkeys.map((whose, i) => (
                        <div key={`p${i}`} className="fact">
                            <div className="grow">
                                <dt className="soft small">Passkey</dt>
                                <dd>{whose === UNREADABLE ? "Not readable" : whose}</dd>
                                <dd className="soft small">Works only in a Bitwarden app</dd>
                            </div>
                            <Fingerprint size={20} aria-hidden />
                        </div>
                    ))}
                </dl>
            )}
            {attachments.length > 0 && (
                <section className="group">
                    <h2>Attachments</h2>
                    <ul className="list">
                        {attachments.map((file) => (
                            <FileRow key={file.id} entry={entry} file={file} />
                        ))}
                    </ul>
                </section>
            )}
            {old.length > 0 && (
                <section className="group">
                    <h2>Password history</h2>
                    <dl className="paper facts">
                        {old.map(({ text, until }, i) => (
                            <FactRow key={i} fact={{ label: Number.isNaN(Date.parse(until)) ? "Before" : `Until ${day(Date.parse(until))}`, text, kind: "secret" }} />
                        ))}
                    </dl>
                </section>
            )}
        </div>
    );
}

function FileRow({ entry, file }: { entry: Entry; file: Attachment }) {
    const { busy, error, run } = useAction();
    const name = typeof file.fileName === "string" ? file.fileName : "Attachment";
    return (
        <li className="row">
            <Tile icon={File} />
            <div className="what">
                <span className="cut">{name}</span>
                <InPlace error={error}>
                    <span className="soft">{file.sizeName}</span>
                </InPlace>
            </div>
            <span className="ends">
                <IconButton label={`Download ${name}`} icon={Download} busy={busy} onClick={() => run(() => saveFile(entry, file))} />
            </span>
        </li>
    );
}
