import type { Source } from "#kit/answers.ts";
import { read } from "./api.ts";
import { DEVICE, get } from "./session.ts";
import { phrase } from "./lib/phrase.ts";
import words from "./words.txt?url";

// What server knows about account.
interface List<T> {
    data: T[];
}

const oldest = (a: { creationDate: string }, b: { creationDate: string }) => a.creationDate.localeCompare(b.creationDate);

export interface Passkey {
    id: string;
    name: string;
    creationDate: string;
}

export const PASSKEYS: Source<Passkey[]> = {
    key: "passkeys",
    read: async (signal) => (await read<List<Passkey>>("api/webauthn", signal)).data.sort(oldest),
};

export interface Device {
    id: string;
    identifier: string;
    typeName: string;
    creationDate: string;
}

// Without this page itself: that one has "Sign out".
export const DEVICES: Source<Device[]> = {
    key: "devices",
    read: async (signal) => (await read<List<Device>>("api/devices", signal)).data.filter((d) => d.identifier !== DEVICE).sort(oldest),
};

export interface Request {
    id: string;
    publicKey: string;
    requestDeviceType: string;
    creationDate: string;
    phrase: string[];
}

let list: Promise<string[]> | undefined;
const wordList = () => (list ??= fetch(words).then(async (r) => (await r.text()).trim().split("\n")));

// Devices waiting to be let in, each with words it shows too.
export const REQUESTS: Source<Request[]> = {
    key: "requests",
    read: async (signal) => {
        const { data } = await read<List<Omit<Request, "phrase">>>("api/auth-requests/pending", signal);
        const email = get().user?.email ?? "";
        return Promise.all(data.sort(oldest).map(async (r) => ({ ...r, phrase: await phrase(email, r.publicKey, await wordList()) })));
    },
};

// New every five minutes.
export const CODE: Source<string> = {
    key: "code",
    read: async (signal) => (await read<{ code: string }>("api/accounts/code", signal)).code,
};
