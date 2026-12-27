import { answers } from "noiseless";
import * as api from "./api.ts";
import { read, write } from "./api.ts";
import * as keys from "./keys.ts";
import * as passkey from "./passkey.ts";
import { load } from "./sdk.ts";
import * as accountKey from "./lib/accountKey.ts";
import * as backup from "./lib/backup.ts";
import { unb64, type Bytes } from "./lib/bytes.ts";
import { Opener } from "./vault/open.ts";

// Vault key stays in this file, gone with page.
export interface User {
    readonly id: string;
    readonly email: string;
}

// `why`: what ended session.
export type State = { readonly user: User; readonly why?: undefined } | { readonly user?: undefined; readonly why?: string };

interface Token extends api.Tokens {
    AccountKeys: keys.AccountKeys;
    UserDecryptionOptions: { WebAuthnPrfOption: keys.PrfOption & { WrappedAccountKey: string } };
}

let state: State = {};
let held: { user: User; vaultKey: string; account: accountKey.AccountKey; opener: Opener; passkey?: Bytes; touched: number } | undefined;
const screens = new Set<() => void>();

export const get = () => state;
export function subscribe(redraw: () => void) {
    screens.add(redraw);
    return () => screens.delete(redraw);
}
function become(next: State) {
    state = next;
    for (const redraw of screens) redraw();
}

const mine = () => {
    if (!held) throw new Error("You are signed out");
    return held;
};

export const opener = () => mine().opener;

let sdk: Promise<keys.Sdk> | undefined;
// At page load: here before passkey is asked for.
export const loadSdk = () => (sdk ??= load().catch((e) => {
    sdk = undefined;
    throw new Error("Reload this page", { cause: e });
}));

const options = () => read<{ options: passkey.TouchOptions }>("identity/accounts/webauthn/assertion-options").then((r) => r.options);

// Read from token: no request.
function userIn(token: string): User {
    const [, claims] = token.split(".");
    const { sub, email } = JSON.parse(new TextDecoder().decode(unb64(claims)));
    return { id: sub, email };
}

async function enter({ prf, id, answer }: passkey.Touched): Promise<void> {
    const form = new URLSearchParams({
        grant_type: "webauthn",
        client_id: "web",
        deviceResponse: JSON.stringify(answer),
    });
    const token = await write<Token>("POST", "identity/connect/token", form);
    const user = userIn(token.access_token);
    // What comes next must hit account on screen.
    if (held && held.user.id !== user.id) throw new Error("Passkey for another account");
    const s = await loadSdk();
    const option = token.UserDecryptionOptions.WebAuthnPrfOption;
    const account = accountKey.open(prf, option.WrappedAccountKey);
    const vaultKey = await keys.unwrap(s, option, prf);
    const opener = held?.opener ?? new Opener(s, vaultKey, await keys.unlock(s, user, vaultKey, token.AccountKeys), account);
    held = { user, vaultKey, account, opener, passkey: id, touched: Date.now() };
    api.begin(token, () => signOut("Your session has ended"));
    if (!state.user) become({ user });
}

export async function signIn(): Promise<void> {
    void loadSdk().catch(() => {});
    await enter(await passkey.touch(await options()));
}

// For what has no undo: touch under two minutes old, by passkey that signed in.
export async function recently(): Promise<void> {
    const { touched, passkey: id } = mine();
    if (Date.now() - touched > 100_000) await enter(await passkey.touch(await options(), id && [id]));
}

// Server keeps no session of page: nothing to tell it.
export function signOut(why?: string): void {
    held?.opener.close();
    held = undefined;
    api.end();
    answers.forget();
    become({ why });
}

// Also if browser brings page back.
addEventListener("pagehide", () => signOut());

function system(): string {
    const ua = navigator.userAgent;
    return /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : "Linux";
}

// `onSecond` runs before second passkey prompt.
export async function join(invite: string, email: string, onSecond: () => void): Promise<void> {
    const s = await loadSdk();
    const { options: make, userId } = await write<{ options: Parameters<typeof passkey.create>[0]; userId: string }>("POST", "api/join/options", { invite, email });
    const made = await passkey.create(make);
    onSecond();
    const touched = await passkey.touch(await options(), [made.id]);
    const { prf, id } = touched;
    const account = await keys.makeAccount(s, userId);
    await write("POST", "api/join", {
        invite,
        email,
        keys: account.keys,
        passkey: { registration: made.registration, name: `${system()} passkey`, ...(await keys.wrapFor(s, prf, account.vaultKey)), ...(await accountKey.create(prf, id)) },
    });
    await enter(touched);
}

export async function addPasskey(name: string, onSecond: () => void): Promise<void> {
    const s = await loadSdk();
    await recently();
    const { options: make } = await write<{ options: Parameters<typeof passkey.create>[0] }>("POST", "api/webauthn/options");
    const made = await passkey.create(make);
    onSecond();
    const { prf, id } = await passkey.touch(await options(), [made.id]);
    const { vaultKey, account } = mine();
    await write("POST", "api/webauthn", { registration: made.registration, name, ...(await keys.wrapFor(s, prf, vaultKey)), ...(await account.wrapFor(prf, id)) });
}

export async function removePasskey(id: string): Promise<void> {
    await recently();
    await write("DELETE", `api/webauthn/${id}`);
    // may be the one that signed in: next prompt takes any
    if (held) held.passkey = undefined;
}

// Of a backup. Signed in, any passkey of its account will do, also one added later.
export async function passwordOf(contents: string): Promise<string> {
    const file = backup.read(contents);
    const { PureCrypto } = await loadSdk();
    if (held) {
        await recently();
        const password = await backup.passwordByAccount(PureCrypto, file, mine().account);
        if (password) return password;
    }
    // Only one that file lists. Server has no part in it, and may have lost its data.
    const { prf, id } = await passkey.touch(passkey.unchecked(), backup.passkeysOf(file));
    const password = await backup.passwordByPasskey(PureCrypto, file, prf, id);
    if (!password) throw new Error("Damaged backup");
    return password;
}

// Lets device in by sealing vault key to it, or turns it away.
export async function answer(request: { id: string; publicKey: string }, approve: boolean): Promise<void> {
    const key = approve ? keys.sealTo(await loadSdk(), request.publicKey, mine().vaultKey) : "";
    await write("PUT", `api/auth-requests/${request.id}`, { key, requestApproved: approve });
}

export function explain(e: unknown): string {
    if (e instanceof DOMException) {
        if (e.name === "InvalidStateError") return "Provider already in use";
        console.error(e);
        return "Browser error";
    }
    return e instanceof Error ? e.message : String(e);
}
