import { forgetAll } from "#kit/answers.ts";
import * as api from "./api.ts";
import { read, write } from "./api.ts";
import * as keys from "./keys.ts";
import * as passkey from "./passkey.ts";
import { load } from "./sdk.ts";
import { unb64 } from "./lib/bytes.ts";
import { Opener } from "./vault/open.ts";

// Who is signed in, and what needs their keys. Vault key stays in this file, gone with page.
export interface User {
    readonly id: string;
    readonly email: string;
}

// No user: `why` says what ended session.
export type State = { readonly user: User; readonly why?: undefined } | { readonly user?: undefined; readonly why?: string };

interface Token extends api.Tokens {
    AccountKeys: keys.AccountKeys;
    UserDecryptionOptions: { WebAuthnPrfOption: keys.PrfOption };
}

let state: State = {};
let held: { user: User; vaultKey: string; opener: Opener; passkey: ArrayBuffer; touched: number } | undefined;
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
    if (!held) throw new Error("You are signed out. Sign in again.");
    return held;
};

export const opener = () => mine().opener;

// Page is a device of account while open.
export const DEVICE = crypto.randomUUID();

let sdk: Promise<keys.Sdk> | undefined;
// Called on page load: SDK here before passkey.
export const loadSdk = () => (sdk ??= load().catch((e) => {
    sdk = undefined;
    throw new Error("A part of this page did not load. Check your connection and try again.", { cause: e });
}));

const options = () => read<{ options: passkey.TouchOptions }>("identity/accounts/webauthn/assertion-options").then((r) => r.options);

// ID and address are in token. No request.
function userIn(token: string): User {
    const [, claims] = token.split(".");
    const { sub, email } = JSON.parse(new TextDecoder().decode(unb64(claims)));
    return { id: sub, email };
}

async function enter({ key, answer }: passkey.Touched): Promise<void> {
    const form = new URLSearchParams({
        grant_type: "webauthn",
        scope: "api offline_access",
        client_id: "web",
        deviceType: "9",
        deviceIdentifier: DEVICE,
        deviceName: "This page",
        deviceResponse: JSON.stringify(answer),
    });
    const token = await write<Token>("POST", "identity/connect/token", form);
    const user = userIn(token.access_token);
    // What comes next must hit account on screen.
    if (held && held.user.id !== user.id) throw new Error(`This passkey belongs to another account. Use one of ${held.user.email}.`);
    const s = await loadSdk();
    const option = token.UserDecryptionOptions.WebAuthnPrfOption;
    const vaultKey = keys.unwrap(s, option, key);
    const opener = held?.opener ?? new Opener(s, vaultKey, await keys.unlock(s, user, vaultKey, token.AccountKeys));
    held = { user, vaultKey, opener, passkey: unb64(option.CredentialId).buffer, touched: Date.now() };
    api.begin(token, () => forget("Your session has ended. Sign in again."));
    if (!state.user) become({ user });
}

export async function signIn(): Promise<void> {
    void loadSdk().catch(() => {});
    await enter(await passkey.touch(await options()));
}

// No undo: needs touch under two minutes old, by passkey that signed in.
export async function recently(): Promise<void> {
    const { touched, passkey: id } = mine();
    if (Date.now() - touched > 100_000) await enter(await passkey.touch(await options(), id));
}

function forget(why?: string): void {
    held?.opener.close();
    held = undefined;
    api.end();
    forgetAll();
    become({ why });
}

export function signOut(why?: string): void {
    if (held) api.leave(`api/devices/${DEVICE}`);
    forget(why);
}

// Closing page signs it out, also if browser brings it back.
addEventListener("pagehide", () => signOut());

// Account from invitation. `onSecond` runs before second passkey prompt.
export async function join(invite: string, email: string, onSecond: () => void): Promise<void> {
    const s = await loadSdk();
    const { options: make, userId } = await write<{ options: Parameters<typeof passkey.create>[0]; userId: string }>("POST", "api/join/options", { invite, email });
    const made = await passkey.create(make);
    onSecond();
    const touched = await passkey.touch(await options(), made.id);
    const account = await keys.makeAccount(s, userId);
    await write("POST", "api/join", {
        invite,
        email,
        keys: account.keys,
        passkey: { registration: made.registration, name: "First passkey", ...keys.wrapFor(s, touched.key, account.vaultKey) },
    });
    await enter(touched);
}

export async function addPasskey(name: string, onSecond: () => void): Promise<void> {
    const s = await loadSdk();
    await recently();
    const { options: make } = await write<{ options: Parameters<typeof passkey.create>[0] }>("POST", "api/webauthn/options");
    const made = await passkey.create(make);
    onSecond();
    const { key } = await passkey.touch(await options(), made.id);
    await write("POST", "api/webauthn", { registration: made.registration, name, ...keys.wrapFor(s, key, mine().vaultKey) });
}

export async function removePasskey(id: string): Promise<void> {
    await recently();
    await write("DELETE", `api/webauthn/${id}`);
    forget("The passkey is removed, and all your devices are signed out.");
}

// Lets waiting device in by sealing vault key to it, or turns it away.
export async function answer(request: { id: string; publicKey: string }, approve: boolean): Promise<void> {
    const key = approve ? keys.sealTo(await loadSdk(), request.publicKey, mine().vaultKey) : "";
    await write("PUT", `api/auth-requests/${request.id}`, { deviceIdentifier: DEVICE, key, requestApproved: approve });
}

export async function deleteAccount(): Promise<void> {
    await recently();
    await write("DELETE", "api/accounts");
    forget("Your account is deleted.");
}

// Error, for people.
export function explain(e: unknown): string {
    if (e instanceof DOMException && e.name === "NotAllowedError") return "The passkey prompt was closed or timed out. Try again.";
    if (e instanceof DOMException && e.name === "InvalidStateError") return "This provider already has a passkey for your account. Choose another provider.";
    return e instanceof Error ? e.message : String(e);
}
