import { useLayoutEffect, useRef, useState, type ReactNode } from "react";

// `.row` height in kit, px.
const ROW = 60;
// Rows change in blocks: most of a scroll draws nothing.
const BLOCK = 20;

// List of any length. Equal rows, so full height from start, and only rows near screen exist.
export function Long<T>({ items, children }: { items: readonly T[]; children: (item: T) => ReactNode }) {
    const list = useRef<HTMLUListElement>(null);
    const [block, setBlock] = useState(0);
    useLayoutEffect(() => {
        const look = () => {
            const above = -(list.current?.getBoundingClientRect().top ?? 0) / ROW;
            setBlock(Math.max(0, Math.floor(above / BLOCK)));
        };
        look();
        addEventListener("scroll", look, { passive: true });
        return () => removeEventListener("scroll", look);
    }, [items]);

    const screens = Math.ceil(innerHeight / ROW / BLOCK);
    const from = Math.max(0, block - 1) * BLOCK;
    const drawn = items.slice(from, (block + screens + 2) * BLOCK);
    return (
        <ul ref={list} className="list" style={{ height: items.length * ROW, paddingTop: Math.min(from, items.length) * ROW }}>
            {drawn.map(children)}
        </ul>
    );
}
