import { Globe, Laptop, Puzzle, Smartphone, type LucideIcon } from "lucide-react";

// Server's names.
export const iconOf = (kind: string): LucideIcon =>
    /extension/i.test(kind) ? Puzzle : /android|ios/i.test(kind) ? Smartphone : /windows|macos|linux/i.test(kind) ? Laptop : Globe;
