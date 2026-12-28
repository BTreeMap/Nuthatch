// Saves a vault that later apps must open. Only until first real vault exists: after that, what apps write anew gets a
// folder of its own.
//
//   e2e/apps.sh newest extension && node --test e2e/save.mjs     needs pg_dump of server's version
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { DOT, SAVED, path } from "./world.mjs";

test("save a vault", (t) => path(t, async (w) => {
  const save = (name, value) => writeFileSync(`${SAVED}/${name}`, value);
  const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
  const joe = await w.browser();
  const provider = await joe.provider();
  await joe.page.addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = async (ask) => {
      const answer = await get(ask);
      window.prf = btoa(String.fromCharCode(...new Uint8Array(answer.getClientExtensionResults().prf.results.first)));
      return answer;
    };
  });
  await joe.join(w.invite("joe@example.org"));
  const prf = await joe.page.evaluate(() => window.prf);
  await joe.chooseServer();
  await joe.signIn();
  const app = await joe.window();
  await app.import(readFileSync(`${SAVED}/export.json`, "utf8"));
  await app.reads("were imported");
  writeFileSync(w.file("map.png"), DOT);
  await app.attach("My passport", w.file("map.png"));
  save("export.json", json(await app.export(joe)));
  save("passkey.json", json({ credential: (await provider.credentials())[0], prf }));
  await joe.press(/^Sign out/);
  await joe.rows("Devices").first().waitFor({ state: "detached" });
  // without comments, and settings that older psql does not know
  const dump = execFileSync("pg_dump", ["--inserts", "--no-owner", w.url()]).toString();
  save("server.sql", dump.replace(/^(--.*|SET .*|SELECT pg_catalog.*|\\(un)?restrict .*)?\n/gm, ""));
}));
