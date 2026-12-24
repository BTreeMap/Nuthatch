import { useEffect, useState } from "react";
import { ChevronRight, Download, LockKeyholeOpen } from "lucide-react";
import { changed } from "#kit/answers.ts";
import { Slip } from "#kit/Copy.tsx";
import { Note } from "#kit/Note.tsx";
import { Tile } from "#kit/Tile.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { CODE } from "../sources.ts";
import { Backup } from "./Backup.tsx";
import { Devices } from "./Devices.tsx";
import { Page } from "./Page.tsx";
import { Passkeys } from "./Passkeys.tsx";
import { Requests } from "./Requests.tsx";

export function Home() {
    return (
        <Page>
            <Requests />
            <section className="group" aria-label="Vault">
                <div className="list">
                    <a href="#vault" className="row">
                        <Tile icon={LockKeyholeOpen} />
                        <span className="what">
                            <span>Vault</span>
                            <span className="soft small cut">Look something up without an app</span>
                        </span>
                        <ChevronRight size={20} aria-hidden />
                    </a>
                    <Backup />
                </div>
            </section>
            <Passkeys />
            <Devices />
            <Account />
        </Page>
    );
}

function Account() {
    const [coding, setCoding] = useState(false);
    return (
        <section className="group">
            <h2>Account</h2>
            <div className="list">
                <button type="button" className="row" aria-expanded={coding} onClick={() => setCoding(!coding)}>
                    <Tile icon={Download} />
                    <span className="grow">Code for exports</span>
                </button>
                {coding && <Code />}
            </div>
        </section>
    );
}

// App wants emailed code before export. This server sends no email, shows code here.
function Code() {
    const { value: code, error } = useAnswer(CODE);
    useEffect(() => {
        const timer = setInterval(() => document.hidden || changed(CODE.key), 30_000);
        return () => clearInterval(timer);
    }, []);
    if (error) return <Note>{error}</Note>;
    return (
        <p className="code soft">
            {code && <Slip text={code} what="code" />} Enter this when your app asks for an emailed code. It changes every 5 minutes.
        </p>
    );
}
