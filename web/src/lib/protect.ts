import type { Sdk } from "../keys.ts";
import { b64, expand, utf8 } from "./bytes.ts";

// Bitwarden's password-protected export: https://bitwarden.com/help/encrypted-export/
// Same key derivation as its SDK.
const ITERATIONS = 600_000;

async function keyFrom(password: string, salt: string): Promise<Uint8Array> {
    const secret = await crypto.subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: utf8.encode(salt), iterations: ITERATIONS }, secret, 256));
    return new Uint8Array([...(await expand(bits, "enc")), ...(await expand(bits, "mac"))]);
}

export async function protect({ symmetric_encrypt_string: seal }: Sdk["PureCrypto"], text: string, password: string): Promise<string> {
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const key = await keyFrom(password, salt);
    return JSON.stringify({
        encrypted: true,
        passwordProtected: true,
        salt,
        kdfType: 0, // PBKDF2
        kdfIterations: ITERATIONS,
        encKeyValidation_DO_NOT_EDIT: seal(crypto.randomUUID(), key),
        data: seal(text, key),
    });
}
