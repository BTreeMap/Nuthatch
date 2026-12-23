import { Slip } from "#kit/Copy.tsx";
import { Page } from "./Page.tsx";
import { Requests } from "./Requests.tsx";
import { useUser } from "./useSession.ts";

export function Connect() {
    const { email } = useUser();
    return (
        <Page up="#">
            <Requests />
            <section className="group">
                <h1>Connect an app</h1>
                <p>
                    In a Bitwarden app, choose <b>Self-hosted</b> and enter <Slip text={location.origin} what="address" />
                </p>
                <p>
                    In an extension for Chrome, Edge or another Chromium browser, choose <b>Log in with passkey</b>.
                </p>
                <p>
                    In any other app, enter <Slip text={email} what="email address" /> and choose <b>Log in with device</b>. The app shows five words, and its request appears on this page. Approve it if the words are the same.
                </p>
            </section>
        </Page>
    );
}
