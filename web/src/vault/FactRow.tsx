import { useEffect, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { IconButton } from "#kit/Button.tsx";
import { CopyIcon } from "#kit/Copy.tsx";
import { opener } from "../session.ts";
import { siteOf } from "./entries.ts";
import { UNREADABLE, type Fact } from "./item.ts";

// One thing item holds: label, text, copy. Secret copies without showing.
export function FactRow({ fact: { label, text, kind } }: { fact: Fact }) {
    const [seen, setSeen] = useState(false);
    if (text === UNREADABLE) {
        return (
            <div className="fact">
                <div className="grow">
                    <dt className="soft small">{label}</dt>
                    <dd className="warn">This could not be read.</dd>
                </div>
            </div>
        );
    }
    if (kind === "code") return <CodeRow label={label} secret={text} />;
    const hidden = kind === "secret" && !seen;
    return (
        <div className="fact">
            <div className="grow">
                <dt className="soft small">{label}</dt>
                {/* Same dots always: length stays secret. */}
                <dd className={kind === "secret" ? "mono" : undefined}>{hidden ? "••••••••" : <Value text={text} isLink={kind === "link"} />}</dd>
            </div>
            <span className="ends">
                {kind === "secret" && text && <IconButton label={hidden ? `Show ${label}` : `Hide ${label}`} icon={hidden ? Eye : EyeOff} onClick={() => setSeen(!seen)} />}
                {text && <CopyIcon text={text} label={`Copy ${label}`} />}
            </span>
        </div>
    );
}

// Only web address becomes link. Others could run or open something.
function Value({ text, isLink }: { text: string; isLink: boolean }) {
    if (!text) return <span className="soft">Empty</span>;
    if (!isLink || !siteOf(text)) return text;
    return (
        <a href={text.includes("://") ? text : `https://${text}`} target="_blank" rel="noreferrer">
            {text.replace(/^https:\/\/|(?<=^https:\/\/[^/]+)\/$/g, "")}
        </a>
    );
}

// One-time code, ring empties while it lasts.
function CodeRow({ label, secret }: { label: string; secret: string }) {
    const [now, setNow] = useState(Date.now);
    let made: { code: string; period: number } | null = null;
    try {
        made = opener().code(secret, now);
    } catch {
        // Key makes no code: show key, lose nothing.
    }
    const period = (made?.period ?? 30) * 1000;
    const turn = Math.floor(now / period);
    useEffect(() => {
        const timer = setTimeout(() => setNow(Date.now()), (turn + 1) * period - Date.now() + 20);
        return () => clearTimeout(timer);
    }, [turn, period, now]);

    if (!made) return <FactRow fact={{ label: `Key of the ${label.toLowerCase()}`, text: secret, kind: "secret" }} />;
    const { code } = made;
    const half = Math.ceil(code.length / 2);
    return (
        <div className="fact">
            <div className="grow">
                <dt className="soft small">{label}</dt>
                <dd className="mono code">
                    {code.slice(0, half)} {code.slice(half)}
                    <svg key={turn} className="ring" viewBox="0 0 20 20" aria-hidden style={{ animationDuration: `${period}ms`, animationDelay: `${turn * period - now}ms` }}>
                        <circle cx="10" cy="10" r="8" pathLength="1" />
                    </svg>
                </dd>
            </div>
            <span className="ends">
                <CopyIcon text={async () => opener().code(secret, Date.now()).code} label={`Copy ${label}`} />
            </span>
        </div>
    );
}
