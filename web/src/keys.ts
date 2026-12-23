import type * as Bitwarden from "@bitwarden/sdk-internal";
import { b64, unb64 } from "./lib/bytes.ts";

// All that Bitwarden's SDK does for page. SDK is argument: tests load it from disk.
export type Sdk = typeof Bitwarden;

export interface AccountKeys {
    publicKeyEncryptionKeyPair: { wrappedPrivateKey: string; signedPublicKey: string };
    signatureKeyPair: { wrappedSigningKey: string };
    securityState: { securityState: string };
}

export interface PrfOption {
    EncryptedPrivateKey: string;
    EncryptedUserKey: string;
    CredentialId: string;
}

// Wraps vault key for one passkey. Key rotation then needs no passkey.
export function wrapFor({ PureCrypto, PublicKeyEncryptionAlgorithm, UnsignedSharedKeyNamespace }: Sdk, passkeyKey: Uint8Array, vaultKey: string) {
    const secret = PureCrypto.make_public_key_encryption_private_key(PublicKeyEncryptionAlgorithm.RsaOaepSha1);
    const open = PureCrypto.derive_public_key_encryption_public_key(secret);
    return {
        encryptedUserKey: PureCrypto.encapsulate_key_unsigned(vaultKey, b64(open), UnsignedSharedKeyNamespace.PasskeyPrf),
        encryptedPublicKey: PureCrypto.wrap_public_key_encryption_public_key(open, unb64(vaultKey)),
        encryptedPrivateKey: PureCrypto.wrap_public_key_encryption_private_key(secret, passkeyKey),
    };
}

// Opens vault key with passkey that just signed in.
export function unwrap({ PureCrypto, UnsignedSharedKeyNamespace }: Sdk, option: PrfOption, passkeyKey: Uint8Array): string {
    const secret = PureCrypto.unwrap_public_key_encryption_private_key(option.EncryptedPrivateKey, passkeyKey);
    return PureCrypto.decapsulate_key_unsigned(option.EncryptedUserKey, secret, UnsignedSharedKeyNamespace.PasskeyPrf) as string;
}

// Seals vault key to device that asked to join.
export const sealTo = ({ PureCrypto, UnsignedSharedKeyNamespace }: Sdk, publicKey: string, vaultKey: string): string =>
    PureCrypto.encapsulate_key_unsigned(vaultKey, publicKey, UnsignedSharedKeyNamespace.AuthRequest) as string;

// SDK client. Never calls server.
function clientOf(sdk: Sdk): Bitwarden.PasswordManagerClient {
    const nowhere = `${location.origin}/answered-on-this-page`;
    return new sdk.PasswordManagerClient({ get_access_token: async () => undefined }, { apiUrl: nowhere, identityUrl: nowhere } as Bitwarden.ClientSettings, new sdk.ManagedSettingsClient());
}

// Keys of new account.
// SDK makes keys without password only for organizations, and posts them itself. So page answers its two requests.
// First: wrapped keys. Second: recovery by organization. Dropped, with organization's key, made only for this call.
export async function makeAccount(sdk: Sdk, userId: string) {
    const rsa = { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-1" };
    const { publicKey } = await crypto.subtle.generateKey(rsa, false, ["encrypt", "decrypt"]);
    const send = globalThis.fetch;
    let posted: { userKeyId: string; accountKeys: AccountKeys } | undefined;
    globalThis.fetch = async (request, init) => {
        const r = new Request(request, init);
        if (!r.url.includes("/answered-on-this-page/")) return send(request, init);
        if (r.url.endsWith("/accounts/keys")) posted = await r.json();
        // SDK reads address back, made-up response lacks it
        return Object.defineProperty(Response.json({}), "url", { value: r.url });
    };
    try {
        const made = await clientOf(sdk)
            .auth()
            .registration()
            .post_keys_for_tde_registration({
                org_id: crypto.randomUUID(),
                org_public_key: b64(await crypto.subtle.exportKey("spki", publicKey)),
                user_id: userId,
                device_identifier: crypto.randomUUID(),
                trust_device: false,
            } as unknown as Bitwarden.TdeRegistrationRequest);
        if (!posted) throw new Error("The keys of the new account were not made. Try again.");
        return { vaultKey: made.user_key as string, keys: { userKeyId: posted.userKeyId, accountKeys: posted.accountKeys } };
    } finally {
        globalThis.fetch = send;
    }
}

// Client that opens vault. Holds vault key until freed.
export async function unlock(sdk: Sdk, user: { id: string; email: string }, vaultKey: string, keys: AccountKeys): Promise<Bitwarden.PasswordManagerClient> {
    const client = clientOf(sdk);
    await client.crypto().initialize_user_crypto({
        userId: user.id,
        email: user.email,
        kdfParams: { pBKDF2: { iterations: 600_000 } },
        accountCryptographicState: {
            V2: {
                private_key: keys.publicKeyEncryptionKeyPair.wrappedPrivateKey,
                signed_public_key: keys.publicKeyEncryptionKeyPair.signedPublicKey,
                signing_key: keys.signatureKeyPair.wrappedSigningKey,
                security_state: keys.securityState.securityState,
            },
        },
        method: { decryptedKey: { decrypted_user_key: vaultKey } },
    } as unknown as Bitwarden.InitUserCryptoRequest);
    return client;
}
