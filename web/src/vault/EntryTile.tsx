import { Box, BookUser, Car, CreditCard, IdCard, KeySquare, Landmark, StickyNote, type LucideIcon } from "lucide-react";
import { Tile } from "#kit/Tile.tsx";
import type { Entry } from "./entries.ts";

const ICONS: Record<number, LucideIcon> = { 2: StickyNote, 3: CreditCard, 4: IdCard, 5: KeySquare, 6: Landmark, 7: Car, 8: BookUser };

// Login: first letter in tone of its site, as in Eider. Else icon of its kind.
export function EntryTile({ entry: { type, name, site }, large }: { entry: Entry; large?: boolean }) {
    return type === 1 ? <Tile id={site ?? name} name={name} large={large} /> : <Tile id={name} icon={ICONS[type] ?? Box} large={large} />;
}
