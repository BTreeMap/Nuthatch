import { useState } from "react";
import { explain } from "../session.ts";

// Runs button's work, says what went wrong.
export function useAction() {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string>();
    const run = async (work: () => Promise<void>) => {
        setBusy(true);
        setError(undefined);
        try {
            await work();
        } catch (e) {
            setError(explain(e));
        } finally {
            setBusy(false);
        }
    };
    return { busy, error, run };
}
