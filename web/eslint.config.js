import js from "@eslint/js";
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import tseslint from "typescript-eslint";

export default tseslint.config(
    { ignores: ["dist"] },
    {
        extends: [js.configs.recommended, ...tseslint.configs.recommended],
        files: ["**/*.{ts,tsx,js,mjs}"],
        languageOptions: {
            ecmaVersion: 2023,
            globals: { ...globals.browser, ...globals.node },
        },
        plugins: {
            "react-hooks": reactHooks,
            "react-refresh": reactRefresh,
        },
        rules: {
            ...reactHooks.configs.recommended.rules,
            "react-refresh/only-export-components": ["warn", { allowConstantExport: true }],
        },
    },
    {
        // Vault is read-only: its code reaches nothing that can change server.
        files: ["src/vault/**"],
        rules: {
            "no-restricted-imports": [
                "error",
                {
                    patterns: [
                        { group: ["**/api.ts"], allowImportNames: ["read", "download"], message: "The vault's screens only read." },
                        { group: ["**/session.ts"], allowImportNames: ["opener"], message: "The vault's screens only open items." },
                    ],
                },
            ],
            "no-restricted-globals": ["error", "fetch", "XMLHttpRequest", "WebSocket"],
        },
    },
);
