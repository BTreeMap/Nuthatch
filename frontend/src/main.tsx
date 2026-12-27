import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "noiseless/kit.css";
import "./index.css";
import { App } from "./App.tsx";
import { loadSdk } from "./session.ts";

void loadSdk().catch(() => {}); // sign-in tries again, and tells

createRoot(document.getElementById("root")!).render(
    <StrictMode>
        <App />
    </StrictMode>,
);
