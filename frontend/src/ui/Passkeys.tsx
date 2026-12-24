import { useState, type FormEvent } from "react";
import { Fingerprint, KeyRound, Plus, Trash2 } from "lucide-react";
import { again } from "#kit/answers.ts";
import { Button, IconButton } from "#kit/Button.tsx";
import { InPlace } from "#kit/InPlace.tsx";
import { Note } from "#kit/Note.tsx";
import { SIZE, tooLong } from "#kit/sizes.ts";
import { Tile } from "#kit/Tile.tsx";
import { Unread } from "#kit/Unread.tsx";
import { Unroll } from "#kit/Unroll.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { useConfirm } from "#kit/useConfirm.tsx";
import { day } from "#kit/words.ts";
import { nuthatch } from "../face.tsx";
import { addPasskey, removePasskey } from "../session.ts";
import { PASSKEYS, type Passkey } from "../sources.ts";
import { useAction } from "./useAction.ts";

export function Passkeys() {
    const answer = useAnswer(PASSKEYS);
    const { value: passkeys, error } = answer;
    const [adding, setAdding] = useState(false);
    const isOnly = passkeys?.length === 1;
    return (
        <section className="group">
            <div className="line">
                <h2 className="grow">
                    <InPlace error={passkeys && error}>
                        <span>Passkeys</span>
                    </InPlace>
                </h2>
                <span className="ends">
                    <IconButton label="Add passkey" icon={Plus} aria-expanded={adding} onClick={() => setAdding(!adding)} />
                </span>
            </div>
            {adding && <Add onDone={() => setAdding(false)} />}
            {answer.tag === "failed" ? (
                <Unread face={nuthatch} busy={answer.busy}>
                    {answer.error}
                </Unread>
            ) : (
                <Unroll ready={passkeys !== undefined}>
                    <ul className="list">
                        {passkeys?.map((p) => (
                            <Row key={p.id} passkey={p} isOnly={isOnly} />
                        ))}
                    </ul>
                </Unroll>
            )}
            {isOnly && !adding && <Note tone="warn">This is your only passkey. Add another.</Note>}
        </section>
    );
}

function Row({ passkey: { id, name, creationDate }, isOnly }: { passkey: Passkey; isOnly: boolean }) {
    const { busy, error, run } = useAction();
    const [question, confirm] = useConfirm();
    const remove = async () => {
        const ask = { tile: <Tile id={id} icon={KeyRound} large />, title: `Remove ${name}?`, body: "This passkey will no longer unlock your vault.", action: "Remove", danger: true };
        if (await confirm(ask))
            void run(async () => {
                await removePasskey(id);
                await again(PASSKEYS).catch(() => {});
            });
    };
    return (
        <li className="row">
            <Tile id={id} icon={KeyRound} />
            <div className="what">
                <span className="cut">{name}</span>
                <InPlace error={error}>
                    <span className="soft">{day(Date.parse(creationDate))}</span>
                </InPlace>
            </div>
            {!isOnly && (
                <span className="ends">
                    <IconButton label={`Remove ${name}`} icon={Trash2} busy={busy} onClick={remove} />
                </span>
            )}
            {question}
        </li>
    );
}

// Name first: providers do not tell theirs reliably, prompts follow each other.
function Add({ onDone }: { onDone: () => void }) {
    const { busy, error, run, clear } = useAction();
    const [second, setSecond] = useState(false);
    const [name, setName] = useState("");
    const add = (e: FormEvent) => {
        e.preventDefault();
        void run(async () => {
            setSecond(false);
            const problem = tooLong("The name", name.trim(), SIZE.name);
            if (problem) throw new Error(problem);
            await addPasskey(name.trim(), () => setSecond(true));
            await again(PASSKEYS).catch(() => {});
            onDone();
        });
    };
    return (
        <form className="field first" onSubmit={add} onChange={clear}>
            <Fingerprint size={20} aria-hidden />
            <InPlace error={error} note={busy && second ? "Use the passkey again to finish." : undefined}>
                <input aria-label="Name" placeholder="Name" autoFocus autoComplete="off" readOnly={busy} aria-invalid={Boolean(error)} value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Escape" && onDone()} />
            </InPlace>
            <Button type="submit" kind="main" busy={busy} disabled={!name.trim()}>
                Add
            </Button>
        </form>
    );
}
