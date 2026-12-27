import { useAction as useKitAction } from "noiseless";
import { NoAnswer } from "../passkey.ts";
import { explain } from "../session.ts";

// Closed prompt needs no words.
const words = (e: unknown) => (e instanceof NoAnswer && e.closed ? undefined : explain(e));

export const useAction = () => useKitAction(words);
