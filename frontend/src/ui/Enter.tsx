import { useState } from "react";
import { Fingerprint } from "lucide-react";
import { Button, Gate, Note } from "noiseless";
import { nuthatch } from "../emblem.tsx";
import { replace } from "../route.ts";
import { join, signIn } from "../session.ts";
import { useAction } from "./useAction.ts";

const NO_PASSKEYS = "This browser does not support passkeys";

export function Enter({ why }: { why?: string }) {
    const { busy, error, run } = useAction();
    const advice = why ?? (window.PublicKeyCredential ? undefined : NO_PASSKEYS);
    return (
        <Gate emblem={nuthatch}>
            <Button kind="main" icon={Fingerprint} busy={busy} onClick={() => run(signIn)}>
                Sign in
            </Button>
            {error ? <Note>{error}</Note> : advice && <Note kind="warn">{advice}</Note>}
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
        <Gate emblem={nuthatch}>
            <div className="soft">
                <p>
                    <b>{email}</b>
                </p>
                <p>If you lose all your passkeys, this vault cannot be recovered.</p>
            </div>
            <Button kind="main" icon={Fingerprint} busy={busy} onClick={start}>
                Create passkey
            </Button>
            {error ? <Note>{error}</Note> : again && <Note kind="ok">Use the passkey again</Note>}
        </Gate>
    );
}
