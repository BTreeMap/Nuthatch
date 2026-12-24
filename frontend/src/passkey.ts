import { b64url, expand, unb64, utf8 } from "./lib/bytes.ts";

export class NoPrf extends Error {
    constructor() {
        super("This provider does not support WebAuthn PRF. Use another.");
    }
}

// `closed`: by person or timeout, who knows it. Else browser never showed prompt.
export class NoAnswer extends Error {
    readonly closed: boolean;

    constructor(closed: boolean) {
        super("The browser did not show the passkey prompt.");
        this.closed = closed;
    }
}

// ms. No person closes a prompt faster.
const SEEN = 500;

async function prompt(ask: () => Promise<Credential | null>): Promise<PublicKeyCredential | null> {
    const asked = performance.now();
    try {
        return (await ask()) as PublicKeyCredential | null;
    } catch (e) {
        throw e instanceof DOMException && e.name === "NotAllowedError" ? new NoAnswer(performance.now() - asked > SEEN) : e;
    }
}

interface CreateOptions extends Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> {
    challenge: string;
    user: { id: string; name: string; displayName: string };
    excludeCredentials: { type: "public-key"; id: string }[];
}

export interface TouchOptions {
    challenge: string;
    rpId: string;
    timeout: number;
    userVerification: UserVerificationRequirement;
}

export interface Touched {
    key: Uint8Array;
    answer: object;
}

const as = <T>(credential: PublicKeyCredential | null) => credential as (PublicKeyCredential & { response: T }) | null;

export async function create(options: CreateOptions) {
    const made = as<AuthenticatorAttestationResponse>(
        await prompt(() =>
            navigator.credentials.create({
                publicKey: {
                    ...options,
                    challenge: unb64(options.challenge),
                    user: { ...options.user, id: unb64(options.user.id) },
                    excludeCredentials: options.excludeCredentials.map((c) => ({ ...c, id: unb64(c.id) })),
                    extensions: { prf: {} },
                },
            }),
        ),
    );
    if (!made?.getClientExtensionResults().prf?.enabled) throw new NoPrf();
    const r = made.response;
    return {
        id: made.rawId,
        registration: {
            authenticatorData: b64url(r.getAuthenticatorData()),
            clientDataJSON: b64url(r.clientDataJSON),
            publicKey: b64url(r.getPublicKey()),
            publicKeyAlgorithm: r.getPublicKeyAlgorithm(),
        },
    };
}

// As in apps: one passkey opens vault everywhere.
const SALT = "passwordless-login";

// Key never goes to server: answer is built field by field.
export async function touch(options: TouchOptions, id?: ArrayBuffer): Promise<Touched> {
    const first = await crypto.subtle.digest("SHA-256", utf8.encode(SALT));
    const got = as<AuthenticatorAssertionResponse>(
        await prompt(() =>
            navigator.credentials.get({
                publicKey: {
                    challenge: unb64(options.challenge),
                    rpId: options.rpId,
                    timeout: options.timeout,
                    userVerification: options.userVerification,
                    allowCredentials: id ? [{ type: "public-key", id }] : [],
                    extensions: { prf: { eval: { first } } },
                },
            }),
        ),
    );
    const prf = got?.getClientExtensionResults().prf?.results?.first;
    if (!got || !prf) throw new NoPrf();
    const secret = new Uint8Array(prf as ArrayBuffer);
    const r = got.response;
    return {
        key: new Uint8Array([...(await expand(secret, "enc")), ...(await expand(secret, "mac"))]),
        answer: {
            id: got.id,
            rawId: b64url(got.rawId),
            type: got.type,
            extensions: {},
            response: {
                authenticatorData: b64url(r.authenticatorData),
                clientDataJSON: b64url(r.clientDataJSON),
                signature: b64url(r.signature),
                userHandle: b64url(r.userHandle),
            },
        },
    };
}
