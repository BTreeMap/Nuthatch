// Only way to server. Adds session's token, renews it hourly.
export class Refused extends Error {
    readonly status: number;

    constructor(status: number, message: string) {
        super(message);
        this.status = status;
    }
}

export interface Tokens {
    access_token: string;
    refresh_token: string;
    expires_in: number;
}

let session: { access: string; refresh: string; until: number } | undefined;
let ended: () => void = () => {};

// `onEnd`: server no longer knows this page, such as signed out from elsewhere.
export function begin({ access_token, refresh_token, expires_in }: Tokens, onEnd: () => void): void {
    // minute early, for slow requests
    session = { access: access_token, refresh: refresh_token, until: Date.now() + (expires_in - 60) * 1000 };
    ended = onEnd;
}

export function end(): void {
    session = undefined;
}

type Body = URLSearchParams | object | undefined;

async function request<T>(method: string, path: string, body?: Body, signal?: AbortSignal, more: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {};
    const mine = session;
    if (mine) headers.authorization = `Bearer ${mine.access}`;
    if (body && !(body instanceof URLSearchParams)) headers["content-type"] = "application/json";
    const init: RequestInit = { method, headers, cache: "no-store", signal, body: body && (body instanceof URLSearchParams ? body : JSON.stringify(body)), ...more };
    const r = await fetch(path, init)
        // Restarting extension or network change drops requests. Reading twice: harmless.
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

let renewing: Promise<void> | undefined;

// Page may stay open for days. Requests together share one renewal.
async function renewed(): Promise<void> {
    if (!session || Date.now() < session.until) return;
    const form = new URLSearchParams({ grant_type: "refresh_token", client_id: "web", refresh_token: session.refresh });
    renewing ??= request<Tokens>("POST", "identity/connect/token", form)
        .then(
            (tokens) => session && begin(tokens, ended),
            (e) => {
                // Refused: session over. Any other failure may pass.
                if (!(e instanceof Refused && e.status < 500)) throw e;
                ended();
                throw new Error("Your session has ended. Sign in again.");
            },
        )
        .finally(() => (renewing = undefined));
    await renewing;
}

// Changes nothing. Vault screens may import this, not `write` (eslint.config.js).
export async function read<T>(path: string, signal?: AbortSignal): Promise<T> {
    await renewed();
    return request<T>("GET", path, undefined, signal);
}

export async function write<T = void>(method: "POST" | "PUT" | "DELETE", path: string, body?: Body): Promise<T> {
    await renewed();
    return request<T>(method, path, body);
}

// Sent even while page closes.
export function leave(path: string): void {
    void request("DELETE", path, undefined, undefined, { keepalive: true }).catch(() => {});
}

// File's contents, by link from server.
export async function download(link: string): Promise<Uint8Array> {
    const r = await fetch(link, { cache: "no-store" }).catch(() => null);
    if (!r?.ok) throw new Error("The file could not be downloaded. Try again.");
    return new Uint8Array(await r.arrayBuffer());
}
