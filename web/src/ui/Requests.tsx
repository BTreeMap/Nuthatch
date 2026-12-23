import { useEffect } from "react";
import { changed } from "#kit/answers.ts";
import { Button } from "#kit/Button.tsx";
import { Note } from "#kit/Note.tsx";
import { Tile } from "#kit/Tile.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { answer } from "../session.ts";
import { DEVICES, REQUESTS, type Request } from "../sources.ts";
import { iconOf } from "./devices.ts";
import { useAction } from "./useAction.ts";

const OFTEN = 3000;

// Devices waiting to be let in. New one shows within seconds.
export function Requests() {
    const { value: requests } = useAnswer(REQUESTS);
    useEffect(() => {
        const timer = setInterval(() => document.hidden || changed(REQUESTS.key), OFTEN);
        return () => clearInterval(timer);
    }, []);
    return requests?.map((request) => <Waiting key={request.id} request={request} />);
}

function Waiting({ request }: { request: Request }) {
    const { busy, error, run } = useAction();
    const decide = (approve: boolean) =>
        run(async () => {
            await answer(request, approve);
            changed(REQUESTS.key);
            // Device signs in a moment later.
            if (approve) setTimeout(() => changed(DEVICES.key), 5000);
        });
    return (
        <section className="paper made" aria-label="Sign-in request">
            <Tile icon={iconOf(request.requestDeviceType)} large />
            <div>
                <h1>{request.phrase.join("-")}</h1>
                <p className="soft">{request.requestDeviceType} wants to sign in. Approve it only if it shows the same words.</p>
            </div>
            <div className="line">
                <Button disabled={busy} onClick={() => decide(false)}>
                    Deny
                </Button>
                <Button kind="main" busy={busy} onClick={() => decide(true)}>
                    Approve
                </Button>
            </div>
            {error && <Note>{error}</Note>}
        </section>
    );
}
