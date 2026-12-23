// `node --test` passes with no files. This fails.
import { globSync } from "node:fs";
import { spawnSync } from "node:child_process";

if (globSync("src/**/*.test.ts").length === 0) {
    console.error("no src/**/*.test.ts found");
    process.exit(1);
}
const { status, error } = spawnSync(process.execPath, ["--test"], { stdio: "inherit" });
if (error) {
    console.error(error.message);
    process.exit(1);
}
process.exit(status ?? 1);
