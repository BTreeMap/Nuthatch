// Only way to server.
export class Refused extends Error {
    readonly status: number;

    constructor(status: number, message: string) {
        super(message);
        this.status = status;
    }
}

export interface Tokens {
    access_token: string;
    expires_in: number;
}

let session: { access: string; until: number } | undefined;
let ended: () => void = () => {};

// Next begins with next passkey touch.
export function begin({ access_token, expires_in }: Tokens, onEnd: () => void): void {
    session = { access: access_token, until: Date.now() + expires_in * 1000 };
    ended = onEnd;
}

// By clock: timer set for the end stands still while computer sleeps.
setInterval(() => session && Date.now() >= session.until && ended(), 1000);

export function end(): void {
    session = undefined;
}

type Body = URLSearchParams | object | undefined;

async function request<T>(method: string, path: string, body?: Body, signal?: AbortSignal): Promise<T> {
    const headers: Record<string, string> = {};
    const mine = session;
    if (mine) headers.authorization = `Bearer ${mine.access}`;
    if (body && !(body instanceof URLSearchParams)) headers["content-type"] = "application/json";
    const init: RequestInit = { method, headers, cache: "no-store", signal, body: body && (body instanceof URLSearchParams ? body : JSON.stringify(body)) };
    const r = await fetch(path, init)
        // Dropped by network change or restarting extension. Reading twice is harmless.
        .catch((e) => (method === "GET" && !signal?.aborted ? fetch(path, init) : Promise.reject(e)))
        .catch(() => {
            throw new Error("The server did not answer. Check your connection and try again.");
        });
    const text = await r.text();
    if (r.ok) return (text ? JSON.parse(text) : undefined) as T;
    if (r.status === 401 && mine && mine === session) ended();
    // proxy in between answers HTML
    const isOurs = r.headers.get("content-type")?.startsWith("application/json");
    throw new Refused(r.status, isOurs ? JSON.parse(text).message : `The server returned an error (HTTP ${r.status}). Try again later.`);
}

// Vault screens may import this, not `write` (eslint.config.js).
export const read = <T>(path: string, signal?: AbortSignal) => request<T>("GET", path, undefined, signal);

export const write = <T = void>(method: "POST" | "PUT" | "DELETE", path: string, body?: Body) => request<T>(method, path, body);

export async function download(link: string): Promise<Uint8Array> {
    const r = await fetch(link, { cache: "no-store" }).catch(() => null);
    if (!r?.ok) throw new Error("The file could not be downloaded. Try again.");
    return new Uint8Array(await r.arrayBuffer());
}
