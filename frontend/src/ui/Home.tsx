import { useEffect } from "react";
import { ChevronRight, Download, LockKeyholeOpen } from "lucide-react";
import { changed, retry } from "#kit/answers.ts";
import { Button } from "#kit/Button.tsx";
import { Slip } from "#kit/Copy.tsx";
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
                <ul className="list">
                    <li>
                        <a href="#vault" className="row">
                            <Tile icon={LockKeyholeOpen} />
                            <span className="what">
                                <span>Vault</span>
                                <span className="soft small cut">Read-only</span>
                            </span>
                            <ChevronRight size={20} aria-hidden />
                        </a>
                    </li>
                    <li>
                        <Backup />
                    </li>
                    <li>
                        <ExportCode />
                    </li>
                </ul>
            </section>
            <Passkeys />
            <Devices />
        </Page>
    );
}

// App wants emailed verification code before export. This server sends no email, shows code here.
function ExportCode() {
    const answer = useAnswer(CODE);
    const failed = answer.tag === "failed";
    useEffect(() => {
        const timer = setInterval(() => document.hidden || changed(CODE.key), 30_000);
        return () => clearInterval(timer);
    }, []);
    return (
        <div className="row">
            <Tile icon={Download} />
            <span className="what">
                <span>Verification code</span>
                <span className="soft small cut">{failed ? "Could not be loaded" : "For exports"}</span>
            </span>
            {answer.value && <Slip text={answer.value} what="code" />}
            {failed && (
                <Button busy={answer.busy} onClick={retry}>
                    Try again
                </Button>
            )}
        </div>
    );
}
