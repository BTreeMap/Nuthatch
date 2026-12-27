export type Bytes = Uint8Array<ArrayBuffer>;

export const utf8 = new TextEncoder();

export function b64(bytes: ArrayBuffer | Uint8Array): string {
    let s = "";
    for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
    return btoa(s);
}

export const b64url = (bytes: ArrayBuffer | Uint8Array | null) => b64(bytes ?? new Uint8Array()).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

export const unb64 = (text: string): Bytes => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

// HKDF-Expand, 32 bytes.
export async function expand(secret: Bytes, info: string): Promise<Bytes> {
    const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, new Uint8Array([...utf8.encode(info), 1])));
}
