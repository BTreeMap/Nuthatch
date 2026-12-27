import { LogOut, Plus } from "lucide-react";
import { answers, day, Empty, IconButton, InPlace, Tile, Unread, Unroll, useAnswer } from "noiseless";
import { write } from "../api.ts";
import { nuthatch } from "../emblem.tsx";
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
                <Unread emblem={nuthatch} busy={answer.busy}>
                    {answer.error}
                </Unread>
            ) : (
                <Unroll ready={devices !== undefined}>
                    {devices?.length === 0 && <Empty emblem={nuthatch}>No devices yet</Empty>}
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
            await answers.again(DEVICES).catch(() => {});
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
