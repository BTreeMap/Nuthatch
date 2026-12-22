// Compresses the page and Bitwarden's SDK into dist/, which the server embeds. Every link gets the version of the
// whole, so that browsers keep the files and still never mix two versions.
import { createHash } from "node:crypto";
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

const all = Object.fromEntries(
  await Promise.all(Object.entries(files).map(async ([name, path]) => [name, await readFile(path)])),
);
const hash = createHash("sha256");
for (const bytes of Object.values(all)) hash.update(bytes);
const version = hash.digest("hex").slice(0, 16);
const link = new RegExp(`"((?:\\./)?(?:${Object.keys(files).join("|").replaceAll(".", "\\.")}))"`, "g");
for (const name of ["index.html", "page.js", "vault.js"]) {
  all[name] = Buffer.from(all[name].toString().replace(link, `"$1?v=${version}"`));
}

await rm("dist", { recursive: true, force: true });
await mkdir("dist");
for (const [name, bytes] of Object.entries(all)) {
  const params = { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length };
  await writeFile(`dist/${name}.br`, brotliCompressSync(bytes, { params }));
}
