import glue from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.js?url";
import wasm from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm?url";
import type { Sdk } from "./keys.ts";

type Glue = Sdk & { __wbg_set_wasm(exports: WebAssembly.Exports): void };

// Loads Bitwarden's SDK, both files served as published.
export async function load(): Promise<Sdk> {
    const code = import(/* @vite-ignore */ glue) as Promise<Glue & WebAssembly.ModuleImports>;
    const module = WebAssembly.compileStreaming(fetch(wasm));
    const sdk = await code;
    const { exports } = await WebAssembly.instantiate(await module, { "./bitwarden_wasm_internal_bg.js": sdk });
    sdk.__wbg_set_wasm(exports);
    sdk.init_sdk(sdk.LogLevel.Error);
    return sdk;
}
