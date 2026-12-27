import wasm from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm?url";
import type { Sdk } from "./keys.ts";

// Package's types leave out `init` and what its WebAssembly imports.
type Glue = Sdk & WebAssembly.ModuleImports & { init(exports: WebAssembly.Exports): void };

export async function load(): Promise<Sdk> {
    const code = import("@bitwarden/sdk-internal") as unknown as Promise<Glue>;
    const module = WebAssembly.compileStreaming(fetch(wasm));
    const sdk = await code;
    const { exports } = await WebAssembly.instantiate(await module, { "./bitwarden_wasm_internal_bg.js": sdk });
    sdk.init(exports);
    sdk.init_sdk(sdk.LogLevel.Error);
    return sdk;
}
