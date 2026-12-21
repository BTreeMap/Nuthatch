// Compresses the page and Bitwarden's SDK into dist/, which the server embeds.
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { brotliCompressSync, constants } from "node:zlib";

const sdk = "node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg";
const files = {
  "index.html": "src/index.html",
  "page.css": "src/page.css",
  "page.js": "src/page.js",
  "vault.js": "src/vault.js",
  "words.txt": "src/words.txt",
  "favicon.svg": "../icon/favicon.svg",
  "sdk.js": `${sdk}.js`,
  "sdk.wasm": `${sdk}.wasm`,
};

await rm("dist", { recursive: true, force: true });
await mkdir("dist");
for (const [name, path] of Object.entries(files)) {
  const bytes = await readFile(path);
  const params = { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length };
  await writeFile(`dist/${name}.br`, brotliCompressSync(bytes, { params }));
}
