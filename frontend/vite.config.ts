import { readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants } from "node:zlib";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// Server embeds dist/ and sends it as is: every browser with passkeys reads Brotli.
const compress: Plugin = {
    name: "compress",
    closeBundle() {
        for (const file of readdirSync("dist", { recursive: true, withFileTypes: true })) {
            if (!file.isFile()) continue;
            const path = join(file.parentPath, file.name);
            const bytes = readFileSync(path);
            const params = { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length };
            writeFileSync(`${path}.br`, brotliCompressSync(bytes, { params }));
            rmSync(path);
        }
    },
};

export default defineConfig({
    plugins: [react(), compress],
    build: {
        target: "es2023",
        assetsInlineLimit: 0, // content policy: no data: address
        modulePreload: { polyfill: false },
    },
});
