import { Globe, Laptop, Puzzle, Smartphone, type LucideIcon } from "lucide-react";

// By server's names for kinds of devices.
export const iconOf = (kind: string): LucideIcon =>
    /extension/i.test(kind) ? Puzzle : /android|ios/i.test(kind) ? Smartphone : /windows|macos|linux/i.test(kind) ? Laptop : Globe;
