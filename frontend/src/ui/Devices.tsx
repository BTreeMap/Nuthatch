import { LogOut, Plus } from "lucide-react";
import { again } from "#kit/answers.ts";
import { Empty } from "#kit/Animal.tsx";
import { IconButton } from "#kit/Button.tsx";
import { InPlace } from "#kit/InPlace.tsx";
import { Tile } from "#kit/Tile.tsx";
import { Unread } from "#kit/Unread.tsx";
import { Unroll } from "#kit/Unroll.tsx";
import { useAnswer } from "#kit/useAnswer.ts";
import { day } from "#kit/words.ts";
import { write } from "../api.ts";
import { nuthatch } from "../face.tsx";
import { DEVICES, type Device } from "../sources.ts";
import { iconOf } from "./devices.ts";
import { useAction } from "./useAction.ts";

export function Devices() {
    const answer = useAnswer(DEVICES);
    const { value: devices, error } = answer;
    return (
        <section className="group">
            <div className="line">
                <h2 className="grow">
                    <InPlace error={devices && error}>
                        <span>Devices</span>
                    </InPlace>
                </h2>
                <span className="ends">
                    <a href="#connect" className="button icon" title="Connect an app" aria-label="Connect an app">
                        <Plus size={20} aria-hidden />
                    </a>
                </span>
            </div>
            {answer.tag === "failed" ? (
                <Unread face={nuthatch} busy={answer.busy}>
                    {answer.error}
                </Unread>
            ) : (
                <Unroll ready={devices !== undefined}>
                    {devices?.length === 0 && <Empty face={nuthatch}>No devices yet</Empty>}
                    <ul className="list">
                        {devices?.map((d) => (
                            <Row key={d.id} device={d} />
                        ))}
                    </ul>
                </Unroll>
            )}
        </section>
    );
}

function Row({ device: { id, typeName, creationDate } }: { device: Device }) {
    const { busy, error, run } = useAction();
    const signOut = () =>
        run(async () => {
            await write("DELETE", `api/devices/${id}`);
            await again(DEVICES).catch(() => {});
        });
    return (
        <li className="row">
            <Tile id={id} icon={iconOf(typeName)} />
            <div className="what">
                <span className="cut">{typeName}</span>
                <InPlace error={error}>
                    <span className="soft">{day(Date.parse(creationDate))}</span>
                </InPlace>
            </div>
            <span className="ends">
                <IconButton label={`Sign out ${typeName}`} icon={LogOut} busy={busy} onClick={signOut} />
            </span>
        </li>
    );
}
