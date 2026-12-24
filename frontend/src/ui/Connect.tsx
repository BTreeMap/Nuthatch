import { Slip } from "#kit/Copy.tsx";
import { Page } from "./Page.tsx";
import { Requests } from "./Requests.tsx";

export function Connect() {
    return (
        <Page up="#">
            <Requests />
            <section className="group">
                <h1>Connect an app</h1>
                <div className="step">
                    <p>
                        In the app, choose <b>Self-hosted</b> and enter the server URL:
                    </p>
                    <div className="line">
                        <Slip text={location.origin} what="server URL" />
                    </div>
                </div>
                <p>
                    In Chrome, Edge and other Chromium browsers, choose <b>Log in with passkey</b>.
                </p>
                <p>
                    In other apps, enter your email and choose <b>Log in with device</b>. Approve the request here if the words match.
                </p>
            </section>
        </Page>
    );
}
