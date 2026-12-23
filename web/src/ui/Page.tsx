import type { ReactNode } from "react";
import { ChevronLeft, LogOut } from "lucide-react";
import { CopyItem } from "#kit/Copy.tsx";
import { Menu, MenuItem } from "#kit/Menu.tsx";
import { Avatar } from "#kit/Tile.tsx";
import { goUp } from "../route.ts";
import { signOut } from "../session.ts";
import { useUser } from "./useSession.ts";

export function Page({ up, children }: { up?: string; children: ReactNode }) {
    const { id, email } = useUser();
    return (
        <div className="page">
            <header>
                {up && (
                    <a href={up} className="button icon back" title="Back" aria-label="Back" onClick={goUp}>
                        <ChevronLeft size={24} aria-hidden />
                    </a>
                )}
                <a href="#" className="app">
                    <img src="/favicon.svg" alt="" width={36} height={36} />
                    Nuthatch
                </a>
                <Menu
                    label={email}
                    trigger={<Avatar id={id} />}
                    head={
                        <div className="who">
                            <Avatar id={id} large />
                            <span className="cut">{email}</span>
                        </div>
                    }
                >
                    <CopyItem text={email}>Copy address</CopyItem>
                    <MenuItem icon={LogOut} onSelect={() => signOut()}>
                        Sign out
                    </MenuItem>
                </Menu>
            </header>
            <main>{children}</main>
        </div>
    );
}
