// Random use of one account in all its apps at once: clicks on whatever a person could reach, awkward text in every field,
// and in a second run a server that is killed and answers that get lost. The judge says what must come of it (judge.mjs).
// Use that reaches little fails too.
//
//   e2e/apps.sh newest extension desktop && node --test e2e/fuzz.mjs
//   e2e/apps.sh newest extension android && FUZZ_APPS=laptop,phone node --test e2e/fuzz.mjs
//
//   FUZZ_SEED      repeats choices, though not their timing (default 1)
//   FUZZ_SECONDS   how long each run goes on (default 60)
//   FUZZ_APPS      of laptop, tablet, desktop, page, phone (default all but phone)
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { DRIVERS, EMAIL, TEXTS } from "./drivers.mjs";
import { SHOP } from "./shop.mjs";
import { path } from "./world.mjs";

const SEED = Number(process.env.FUZZ_SEED ?? 1);
const SECONDS = Number(process.env.FUZZ_SECONDS ?? 60);
const APPS = (process.env.FUZZ_APPS ?? "laptop,tablet,desktop,page").split(",");

/** Numbers from 0 to 1, same for same seed. */
const numbers = (seed) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let n = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  n = (n + Math.imul(n ^ (n >>> 7), 61 | n)) ^ n;
  return ((n ^ (n >>> 14)) >>> 0) / 2 ** 32;
};

const FITTING = {
  number: ["0", "7", "128", "-1", "99999"], email: [EMAIL, "a@b"], password: ["hunter2", "a longer one, 9 words", "🦉🦉"],
  uri: [`${SHOP}/login`, "shop.example.com", "androidapp://com.example", "not an address"],
  totp: ["JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8", "not a key"],
};
/** Person signs out there, or sets when app does so by itself. */
const LEAVES = /account-|add account|log ?out|lock|timeout/i;
/** Ends a form or answers a question. */
const SENDS = /^(Save|Yes|Add|Create|Import|Delete|Archive|Ok|Continue|Upload|Remove|Approve|Confirm access|Scan my vault)$/i;

/** Screen with something on it that no longer moves. */
async function atRest(app) {
  let last;
  for (const end = Date.now() + 10_000; Date.now() < end; await delay(60)) {
    const now = await app.look();
    const text = JSON.stringify(now);
    if (now.controls.length && (app.isStill || text === last)) return now;
    last = text;
  }
  throw new Error(`nothing to click: ${last.slice(0, 200)}`);
}

const within = (ms, work) => Promise.race([work, delay(ms, undefined, { ref: false }).then(() => Promise.reject(new Error("it hangs")))]);

/**
 * Until it works: app may be restarting, or learn only now that it was signed out, or server is gone.
 * Extension that signed in just then shows nothing for up to 5 minutes (AGENTS.md, section 5).
 */
async function insists(work, note) {
  for (const end = Date.now() + 6 * 60_000; ; await delay(1000)) {
    try {
      return await within(60_000, work());
    } catch (e) {
      note(`! ${String(e).split("\n")[0].slice(0, 160)}`);
      if (Date.now() > end) throw e;
    }
  }
}

/** Uses one app until `end`: takes what it has taken least, fills in what is needed, and sends a form more often than not. */
async function use(app, random, end, judge) {
  const pick = (list) => list[Math.floor(random() * list.length)];
  const taken = new Map(), places = new Set();
  // names of items differ from run to run: they do not make a control another one
  const own = (name) => TEXTS.reduce((left, text) => (text.length > 2 ? left.replaceAll(text.trim().slice(0, 40), "*") : left), name).replace(/\d+/g, "0");
  const keyOf = (place, { kind, name }) => `${place} ${kind} ${own(name)}`;
  const later = () => Date.now() + 2 * random() * app.gap * 1000;
  let steps = 0, next = later();
  const note = (what) => judge.note(`${app.name}: ${what}`);
  const say = (what) => {
    steps++;
    note(what);
  };
  const endings = async () => judge.endings(await app.device?.());
  let before = await endings(), mayBeOut = !app.device;
  /** One thing that a person does. */
  const step = async () => {
    const { place, controls: all } = await atRest(app);
    if (app.isOut({ place, controls: all })) {
      say(`signs in, from ${place}`);
      const now = await endings();
      // its copy of the vault is gone
      if (!mayBeOut && now === before) judge.odd.push(`${app.name} is signed out, though nobody did that`);
      [before, mayBeOut] = [now, true];
      await app.enter();
      mayBeOut = !app.device;
      return;
    }
    places.add(`${app.kind}${place}`);
    if (Date.now() > next) {
      const [what, work] = pick(Object.entries(app.wholes));
      say(what);
      return work().finally(() => (next = later()));
    }
    const controls = all.filter(({ name }) => !app.avoids?.test(name));
    const luck = random();
    if (luck < 0.03 || !controls.length) {
      say("goes elsewhere");
      return app.back();
    }
    const empty = controls.filter((c) => c.isEmpty), needed = empty.filter((c) => c.isNeeded), sends = controls.filter((c) => SENDS.test(c.name));
    const least = (list) => {
      const weigh = (c) => 1 / (1 + (taken.get(keyOf(place, c)) ?? 0)) ** 2;
      let at = random() * list.reduce((sum, c) => sum + weigh(c), 0);
      return list.find((c) => (at -= weigh(c)) <= 0) ?? list.at(-1);
    };
    const c = needed.length && luck < 0.6 ? pick(needed) : empty.length && sends.length && luck < 0.4 ? least(empty) : sends.length && luck < 0.7 ? least(sends) : least(controls);
    taken.set(keyOf(place, c), (taken.get(keyOf(place, c)) ?? 0) + 1);
    if (!c.writes) {
      mayBeOut ||= LEAVES.test(`${place} ${c.name}`);
      say(`${place}: ${c.name || c.kind}`);
      return app.click(c);
    }
    const text = pick((FITTING[c.kind] ?? TEXTS).filter(app.types ?? Boolean));
    say(`${place}: ${c.name || c.kind} = ${text.slice(0, 40)}`);
    return app.write(c, text);
  };
  while (Date.now() < end) {
    try {
      await within(60_000, step());
    } catch (e) {
      note(`! ${String(e).split("\n")[0].slice(0, 160)}`);
      await insists(app.again, note);
    }
  }
  return { name: app.name, steps, places };
}

const kinds = (journal) => new Set(journal.map((line) => line.match(/ 200 ((POST|PUT|DELETE) \/api\/(ciphers|folders)\S*)/)?.[1].replace(/[\da-f]{8}-[\da-f-]{27}/g, "*")).filter(Boolean));

for (const isRough of [false, true]) {
  test(`random use${isRough ? " while answers get lost and the server is killed" : ""}, seed ${SEED}`, (t) => path(t, async (w) => {
    w.judge.isRandom = true;
    const random = numbers(SEED);
    writeFileSync(w.file("plan.txt"), "a plan");

    // account page that lets every device in
    const doorman = await w.browser();
    await w.saved(doorman);
    await doorman.signInToPage();
    let isOver = false;
    const letsIn = (async () => {
      while (!isOver && !doorman.page.isClosed()) {
        await doorman.waiting().getByRole("button", { name: "Approve" }).first().click({ timeout: 500 }).catch(() => {});
        await doorman.button("Sign in").click({ timeout: 500 }).catch(() => {});
      }
    })();

    const apps = [];
    for (const name of APPS) apps.push(await DRIVERS[name](w, name, numbers(SEED + 10 + apps.length)));
    const end = Date.now() + SECONDS * 1000;
    const note = (what) => w.judge.note(what);
    const used = Promise.allSettled(apps.map((app, i) => use(app, numbers(SEED + 1 + i), end, w.judge)));
    while (isRough && Date.now() < end - 10_000) {
      await delay(4000 + random() * 12_000);
      if (random() < 0.6) w.lose([/^POST \/api/, /^PUT \/api/, /^DELETE \/api/, /^GET \/api/][Math.floor(random() * 4)]);
      else {
        note("the server is killed");
        await w.kill();
        await delay(random() * 4000);
        await w.boot();
      }
    }
    const all = (await used).map(({ value, reason }) => {
      if (reason) throw reason;
      return value;
    });
    // Two changes that meet inside an app: one is lost there until its next sync (AGENTS.md, section 5).
    for (const app of apps) await insists(app.finish, note);
    isOver = true;
    await letsIn;
    const places = new Set(all.flatMap((one) => [...one.places])), changes = kinds(w.journal);
    console.error(`${all.map((one) => `${one.name} ${one.steps}`).join(", ")} steps, ${places.size} places, ${changes.size} kinds of changes: ${[...changes].join(", ")}`);
    if (process.env.FUZZ_SHOW) console.error(w.journal.join("\n"));
    // Half of the least it ever reached. Less = screens have changed, and clicks reach nothing any more.
    assert.ok(all.every(({ steps }) => steps > SECONDS / 20) && places.size >= 7 && changes.size >= 3, "random use reaches too little");
  }, 10 + SECONDS / 60));
}
