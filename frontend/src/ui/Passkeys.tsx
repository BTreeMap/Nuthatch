import { useState, type FormEvent } from "react";
import { Fingerprint, KeyRound, Plus, Trash2 } from "lucide-react";
import { again } from "#kit/answers.ts";
import { Button, IconButton } from "#kit/Button.tsx";
import { Note } from "#kit/Note.tsx";
import { SIZE, tooLong } from "#kit/sizes.ts";
import { Tile } from "#kit/Tile.tsx";
import { Unroll } from "#kit/Unroll.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { useConfirm } from "#kit/useConfirm.tsx";
import { day } from "#kit/words.ts";
import { addPasskey, removePasskey } from "../session.ts";
import { PASSKEYS, type Passkey } from "../sources.ts";
import { useAction } from "./useAction.ts";

export function Passkeys() {
    const { value: passkeys, error: unread } = useAnswer(PASSKEYS);
    const { busy, error, run } = useAction();
    const [question, confirm] = useConfirm();
    const [adding, setAdding] = useState(false);

    const remove = async ({ id, name }: Passkey) => {
        const ask = { tile: <Tile id={id} icon={KeyRound} large />, title: `Remove ${name}?`, body: "This passkey will no longer unlock your vault.", action: "Remove", danger: true };
        if (await confirm(ask))
            void run(async () => {
                await removePasskey(id);
                await again(PASSKEYS).catch(() => {});
            });
    };
    return (
        <section className="group">
            <div className="line">
                <h2 className="grow">Passkeys</h2>
                <span className="ends">
                    <IconButton label="Add passkey" icon={Plus} aria-expanded={adding} onClick={() => setAdding(!adding)} />
                </span>
            </div>
            {adding && <Add onDone={() => setAdding(false)} />}
            {(error ?? unread) && <Note>{error ?? unread}</Note>}
            {(passkeys || !unread) && (
                <Unroll ready={passkeys !== undefined}>
                    <ul className="list">
                        {passkeys?.map((p) => (
                            <li key={p.id} className="row">
                                <Tile id={p.id} icon={KeyRound} />
                                <div className="what">
                                    <span className="cut">{p.name}</span>
                                    <span className="soft small">{day(Date.parse(p.creationDate))}</span>
                                </div>
                                {passkeys.length > 1 && (
                                    <span className="ends">
                                        <IconButton label={`Remove ${p.name}`} icon={Trash2} busy={busy} onClick={() => remove(p)} />
                                    </span>
                                )}
                            </li>
                        ))}
                    </ul>
                </Unroll>
            )}
            {passkeys?.length === 1 && !adding && <Note tone="warn">This is your only passkey. If you lose it, nobody can open your vault. Add one from another provider, or a security key.</Note>}
            {question}
        </section>
    );
}

// Name first: providers do not tell theirs reliably, prompts follow each other.
function Add({ onDone }: { onDone: () => void }) {
    const { busy, error, run } = useAction();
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
        <>
            <form className="field first" onSubmit={add}>
                <Fingerprint size={20} aria-hidden />
                <input aria-label="Name of the passkey" placeholder="Name, such as its provider" autoFocus autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Escape" && onDone()} />
                <Button type="submit" kind="main" busy={busy} disabled={!name.trim()}>
                    Add
                </Button>
            </form>
            {error ? <Note>{error}</Note> : second && <Note tone="ok">Use the new passkey once more. This time it encrypts your vault key.</Note>}
        </>
    );
}
