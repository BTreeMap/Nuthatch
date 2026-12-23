import { expand, unb64 } from "./bytes.ts";

// Five words from asking device's key, on both devices. Same words: nobody swapped key.
export async function phrase(email: string, publicKey: string, words: readonly string[]): Promise<string[]> {
    let n = (await expand(unb64(publicKey), email)).reduce((n, b) => (n << 8n) | BigInt(b), 0n);
    const out: string[] = [];
    for (let i = 0; i < 5; i++) {
        out.push(words[Number(n % BigInt(words.length))]);
        n /= BigInt(words.length);
    }
    return out;
}
