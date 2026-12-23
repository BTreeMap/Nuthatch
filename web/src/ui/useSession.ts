import { useSyncExternalStore } from "react";
import { get, subscribe, type User } from "../session.ts";

export const useSession = () => useSyncExternalStore(subscribe, get);

// Behind sign-in only.
export function useUser(): User {
    const { user } = useSession();
    if (!user) throw new Error("Nobody is signed in.");
    return user;
}
