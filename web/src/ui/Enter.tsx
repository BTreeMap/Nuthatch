import { useState } from "react";
import { Fingerprint } from "lucide-react";
import { Button } from "#kit/Button.tsx";
import { Gate } from "#kit/Gate.tsx";
import { Note } from "#kit/Note.tsx";
import { nuthatch } from "../face.tsx";
import { replace } from "../route.ts";
import { join, signIn } from "../session.ts";
import { useAction } from "./useAction.ts";

const NO_PASSKEYS = "This browser does not support passkeys. Open this page in another one.";

export function Enter({ why }: { why?: string }) {
    const { busy, error, run } = useAction();
    const note = error ?? why ?? (window.PublicKeyCredential ? undefined : NO_PASSKEYS);
    return (
        <Gate face={nuthatch} foot={<p className="soft small">To create an account, open your invitation link.</p>}>
            <Button kind="main" icon={Fingerprint} busy={busy} onClick={() => run(signIn)}>
                Sign in
            </Button>
            {note && <Note>{note}</Note>}
        </Gate>
    );
}

export function Join({ invite, email }: { invite: string; email: string }) {
    const { busy, error, run } = useAction();
    const [again, setAgain] = useState(false);
    const start = () =>
        run(async () => {
            setAgain(false);
            await join(invite, email, () => setAgain(true));
            replace("");
        });
    return (
        <Gate face={nuthatch}>
            <p className="soft">
                This account is for <b>{email}</b>.<br />
                Only your passkeys can open its vault. If you lose them all, nobody can.
            </p>
            <Button kind="main" icon={Fingerprint} busy={busy} onClick={start}>
                Create passkey
            </Button>
            {error ? <Note>{error}</Note> : again && <Note tone="ok">Use the same passkey once more. This time it encrypts your vault key.</Note>}
        </Gate>
    );
}
