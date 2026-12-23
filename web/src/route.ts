import { useLayoutEffect, useSyncExternalStore } from "react";

// Place in page, in address after #: never sent to server, still there after sign-in.
export type Route =
    | { readonly page: "home" }
    | { readonly page: "connect" }
    | { readonly page: "vault" }
    | { readonly page: "item"; readonly id: string }
    | { readonly page: "join"; readonly invite: string; readonly email: string }
    // Apps offer single sign-on, and open this for it.
    | { readonly page: "sso" };

export function parse(hash: string): Route {
    const place = hash.replace(/^#/, "");
    if (place.startsWith("/sso")) return { page: "sso" };
    if (place === "connect" || place === "vault") return { page: place };
    const [, id] = /^vault\/([\w-]+)$/.exec(place) ?? [];
    if (id) return { page: "item", id };
    const link = new URLSearchParams(place);
    const invite = link.get("invite");
    return invite ? { page: "join", invite, email: link.get("email") ?? "" } : { page: "home" };
}

// Places behind this one in tab. Browser keeps number with each.
const depth = () => (history.state as { depth?: number } | null)?.depth ?? 0;
let last = depth();

// Scroll of each place left. Browser would restore it too early, before place is drawn.
history.scrollRestoration = "manual";
const left = new Map<number, number>();
let down = 0;
addEventListener("scroll", () => (down = scrollY), { passive: true });

addEventListener("hashchange", () => {
    left.set(last, down);
    // New place: top. Back and Forward: place has depth already.
    const isNew = history.state === null;
    if (isNew) history.replaceState({ depth: last + 1 }, "");
    last = depth();
    down = isNew ? 0 : (left.get(last) ?? 0);
});

// Place is drawn, not yet seen.
function settle(): void {
    scrollTo(0, down);
    dispatchEvent(new Event("scroll")); // long list draws rows here
}

const subscribe = (redraw: () => void) => {
    addEventListener("hashchange", redraw);
    return () => removeEventListener("hashchange", redraw);
};

export function useRoute(): Route {
    const hash = useSyncExternalStore(subscribe, () => location.hash);
    useLayoutEffect(settle, [hash]);
    return parse(hash);
}

// Goes elsewhere, no way back.
export function replace(hash: string): void {
    history.replaceState(history.state, "", hash || location.pathname);
    dispatchEvent(new HashChangeEvent("hashchange"));
}

// Up. Where up is back, goes back: list keeps its place.
export function goUp(e: { preventDefault(): void }): void {
    if (depth() === 0) return;
    e.preventDefault();
    history.back();
}

// Typed here, for Back.
export const typed = (): string => (history.state as { typed?: string } | null)?.typed ?? "";
export const keepTyped = (text: string) => history.replaceState({ ...history.state, typed: text }, "");
