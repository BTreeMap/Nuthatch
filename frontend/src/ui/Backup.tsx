import { useState } from "react";
import { Archive, Download, FolderOpen, Upload } from "lucide-react";
import { day, IconButton, InPlace, Note, Slip, Tile, useAnswer } from "noiseless";
import { recently } from "../session.ts";
import { PASSKEYS, type Passkey } from "../sources.ts";
import { backUp, type Made } from "../vault/backup.ts";
import { REVISION } from "../vault/source.ts";
import { openBackup, type Opened } from "./openBackup.ts";
import { useAction } from "./useAction.ts";
import { useUser } from "./useSession.ts";

// No secret: may outlive page.
interface Last {
    readonly at: number;
    readonly revision: number;
    readonly newest: string;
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

export function Backup() {
    const { id } = useUser();
    const { value: revision } = useAnswer(REVISION);
    const { value: passkeys } = useAnswer(PASSKEYS);
    const { busy, error, run } = useAction();
    const [last, setLast] = useState(() => recall(id));
    const [made, setMade] = useState<Made>();
    const [opened, setOpened] = useState<Opened>();

    const save = () =>
        run(async () => {
            await recently();
            const file = await backUp();
            const now = { at: Date.now(), revision: file.revision, newest: file.newest };
            note(id, now);
            setLast(now);
            setMade(file);
            setOpened(file);
        });
    return (
        <>
            <li>
                <div className="row">
                    <Tile icon={Archive} />
                    <div className="what">
                        <span>Backup</span>
                        <InPlace error={error}>
                            <span className="soft cut">{about(last, revision, passkeys)}</span>
                        </InPlace>
                    </div>
                    <span className="ends">
                        <IconButton label="Download backup" icon={Download} busy={busy} onClick={save} />
                    </span>
                </div>
                {made && made.attachments > 0 && <Note kind="warn">Attachments are not included</Note>}
                {made && made.lacking.length > 0 && <Note kind="warn">Not saved in full: {made.lacking.join(", ")}.</Note>}
            </li>
            <li>
                <Password opened={opened} onOpen={setOpened} />
            </li>
        </>
    );
}

function Password({ opened, onOpen }: { opened: Opened | undefined; onOpen: (opened: Opened) => void }) {
    const { busy, error, run } = useAction();
    const open = () =>
        run(async () => {
            const next = await openBackup();
            if (next) onOpen(next);
        });
    return (
        <div className="row">
            <Tile icon={Upload} />
            <div className="what">
                <span>Backup password</span>
                <InPlace error={error}>
                    <span className="soft cut">{opened?.name.replace(/\.json$/, "") ?? "For imports"}</span>
                </InPlace>
            </div>
            {opened && <Slip text={opened.password} what="password" />}
            <span className="ends">
                <IconButton label="Choose backup" icon={FolderOpen} busy={busy} onClick={open} />
            </span>
        </div>
    );
}

function about(last: Last | undefined, revision: number | undefined, passkeys: readonly Passkey[] | undefined): string {
    if (!last) return "No backup yet";
    if (revision !== undefined && revision !== last.revision) return `Vault changed since ${day(last.at)}`;
    if (passkeys?.some(({ creationDate }) => creationDate > last.newest)) return `Passkey added since ${day(last.at)}`;
    return day(last.at);
}
