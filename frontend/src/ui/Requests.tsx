import { useEffect } from "react";
import { answers, Button, InPlace, Tile, useAnswer } from "noiseless";
import { answer } from "../session.ts";
import { DEVICES, REQUESTS, type Request } from "../sources.ts";
import { iconOf } from "./devices.ts";
import { useAction } from "./useAction.ts";

const OFTEN = 3000;

export function Requests() {
    const { value: requests } = useAnswer(REQUESTS);
    useEffect(() => {
        const timer = setInterval(() => document.hidden || answers.changed(REQUESTS.key), OFTEN);
        return () => clearInterval(timer);
    }, []);
    return requests?.map((request) => <Waiting key={request.id} request={request} />);
}

function Waiting({ request }: { request: Request }) {
    const { busy, error, run } = useAction();
    const decide = (approve: boolean) =>
        run(async () => {
            await answer(request, approve);
            answers.changed(REQUESTS.key);
            // Device signs in a moment later.
            if (approve) setTimeout(() => answers.changed(DEVICES.key), 5000);
        });
    return (
        <section className="paper made" aria-label="Sign-in request">
            <Tile icon={iconOf(request.requestDeviceType)} large />
            <div>
                <h1>{request.phrase.join("-")}</h1>
                <InPlace error={error}>
                    <span className="soft">{request.requestDeviceType} wants to sign in. Approve only if it shows these words.</span>
                </InPlace>
            </div>
            <div className="line">
                <Button disabled={busy} onClick={() => decide(false)}>
                    Deny
                </Button>
                <Button kind="main" busy={busy} onClick={() => decide(true)}>
                    Approve
                </Button>
            </div>
        </section>
    );
}
