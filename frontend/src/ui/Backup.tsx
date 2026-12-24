import { useState, type FormEvent } from "react";
import { Archive, KeyRound } from "lucide-react";
import { Button } from "#kit/Button.tsx";
import { InPlace } from "#kit/InPlace.tsx";
import { Note } from "#kit/Note.tsx";
import { Tile } from "#kit/Tile.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { day } from "#kit/words.ts";
import { recently } from "../session.ts";
import { backUp, type Backup as Made } from "../vault/backup.ts";
import { REVISION } from "../vault/source.ts";
import { useAction } from "./useAction.ts";
import { useUser } from "./useSession.ts";

// No secret: may outlive page.
interface Last {
    readonly at: number;
    readonly revision: number;
}

// Storage may be off, full, edited by hand.
function recall(id: string): Last | undefined {
    try {
        return JSON.parse(localStorage.getItem(`backup:${id}`) ?? "null") ?? undefined;
    } catch {
        return undefined;
    }
}
function note(id: string, last: Last): void {
    try {
        localStorage.setItem(`backup:${id}`, JSON.stringify(last));
    } catch {
        // file is saved, only date is lost
    }
}

const MIN = 12;

export function Backup() {
    const { id } = useUser();
    const { value: revision } = useAnswer(REVISION);
    const { busy, error, run, clear } = useAction();
    const [last, setLast] = useState(() => recall(id));
    const [asking, setAsking] = useState(false);
    const [password, setPassword] = useState("");
    const [made, setMade] = useState<Made>();

    const toggle = () => {
        setAsking(!asking);
        setPassword("");
        setMade(undefined);
        clear();
    };
    const save = (e: FormEvent) => {
        e.preventDefault();
        void run(async () => {
            await recently();
            const backup = await backUp(password);
            const now = { at: Date.now(), revision: backup.revision };
            note(id, now);
            setLast(now);
            setAsking(false);
            setPassword("");
            setMade(backup);
        });
    };
    return (
        <>
            <button type="button" className="row" aria-expanded={asking} onClick={toggle}>
                <Tile icon={Archive} />
                <span className="what">
                    <span>Backup</span>
                    <span className="soft small cut">{about(last, revision)}</span>
                </span>
            </button>
            {asking && (
                <form className="group" onSubmit={save} onChange={clear}>
                    <div className="field first">
                        <KeyRound size={20} aria-hidden />
                        {/* Shown as typed: with typo nobody could open file. */}
                        <InPlace error={error}>
                            <input aria-label="Password" placeholder="Password" autoFocus autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} aria-invalid={Boolean(error)} value={password} onChange={(e) => setPassword(e.target.value)} onKeyDown={(e) => e.key === "Escape" && toggle()} />
                        </InPlace>
                        <Button type="submit" kind="main" busy={busy} disabled={password.length < MIN}>
                            Download
                        </Button>
                    </div>
                    <p className="soft">At least {MIN} characters. Store it outside this vault.</p>
                </form>
            )}
            {made && made.attachments > 0 && <Note tone="warn">Attachments are not included. Download them from their items.</Note>}
            {made && made.lacking.length > 0 && <Note tone="warn">Not saved in full: {made.lacking.join(", ")}.</Note>}
        </>
    );
}

function about(last: Last | undefined, revision: number | undefined): string {
    if (!last) return "No backup yet";
    if (revision === undefined || revision === last.revision) return day(last.at);
    return `Vault changed since ${day(last.at)}`;
}
