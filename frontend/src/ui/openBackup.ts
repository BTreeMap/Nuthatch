import { choose } from "../lib/choose.ts";
import { passwordOf } from "../session.ts";

export interface Opened {
    readonly name: string;
    readonly password: string;
}

// Null: nobody chose a file.
export async function openBackup(): Promise<Opened | null> {
    const file = await choose(".json");
    return file && { name: file.name, password: await passwordOf(await file.text()) };
}
