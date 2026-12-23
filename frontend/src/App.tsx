import { useRoute } from "./route.ts";
import { Connect } from "./ui/Connect.tsx";
import { Enter, Join } from "./ui/Enter.tsx";
import { Home } from "./ui/Home.tsx";
import { useSession } from "./ui/useSession.ts";
import { ItemPage } from "./vault/ItemPage.tsx";
import { VaultPage } from "./vault/VaultPage.tsx";

const NO_SSO = "This server does not support single sign-on. In the app, choose Log in with passkey or Log in with device.";

export function App() {
    const route = useRoute();
    const { user, why } = useSession();
    if (route.page === "join") return <Join {...route} />;
    if (!user) return <Enter why={route.page === "sso" ? NO_SSO : why} />;
    switch (route.page) {
        case "connect":
            return <Connect />;
        case "vault":
            return <VaultPage />;
        case "item":
            return <ItemPage id={route.id} />;
        default:
            return <Home />;
    }
}
