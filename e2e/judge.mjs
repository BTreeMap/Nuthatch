// Judge of every test. Hears all that apps ask and are told, and keeps by it a model of each vault. Server must have the same
// after each change and after its end, and so must each app, though nobody pressed Sync. App that made a change is no witness
// of it: it shows its own copy.
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { Vault, differences } from "./model.mjs";

const json = (bytes) => {
  try {
    return JSON.parse(bytes);
  } catch {
    return undefined;
  }
};
const claims = (token) => json(Buffer.from(token?.split(".")[1] ?? "", "base64url"));
const seconds = (date) => Math.floor(Date.parse(date) / 1000);

/** Item as server has it. App sent only its type, key, reprompt and blob (`data`). */
const MEMBERS =
  "archivedDate,attachments,collectionIds,creationDate,data,deletedDate,edit,favorite,folderId,id,key,object," +
  "organizationId,organizationUseTotp,permissions,reprompt,revisionDate,type,viewPassword";
/** Another member or version = app has changed what it writes. */
const isBlob = (item) => Object.keys(item).sort().join() === MEMBERS && json(item.data)?.format_version === 1;
const itemsIn = (value) => (!value || typeof value !== "object" ? [] : value.object === "cipherDetails" ? [value] : Object.values(value).flatMap(itemsIn));

/** ms. Busy machine takes long, only something lost takes this long. */
const LATE = 30_000;

/** Apps guess where a website changes passwords, and ask whether this account pays. */
const ASKED_IN_VAIN = /^GET \/(icons\/change-password-uri|api\/account\/billing\/)/;

export class Judge {
  /** every answer of server, and what else happened */
  journal = [];
  refused = [];
  /** begins of refusals that may go on coming */
  #known = [];
  /** refusals that need an excuse */
  #doubts = [];
  /** what must not happen */
  odd = [];
  /** Several devices change one vault at random: refusal is right when other device was first. */
  isRandom = false;
  /** Whether each app must keep what server has: not once server lost its data. */
  isInStep = true;

  /** by user's id: vault as it must be, and tokens, newest last */
  #people = new Map();
  /** by device's id: how often somebody signed it out from afar */
  #ended = new Map();
  /** changes under way, and how many were answered */
  #open = 0;
  #changes = 0;
  #looks = new Set();
  #start = Date.now();

  /** `get`: asks server for a path of its API with a token. `copies`: [app, user's id, vault] of each app that is signed in. */
  constructor({ get, copies, restart }) {
    Object.assign(this, { get, copies, restart });
  }

  note(what) {
    this.journal.push(`${((Date.now() - this.#start) / 1000).toFixed(1)}s ${what}`);
  }

  /** Server has other data from now on. */
  forget() {
    if (this.#people.size) this.isInStep = false;
    this.#people.clear();
  }

  /** Begin of a request. */
  asks(head) {
    const [method, path] = head.split(" ", 2);
    if (method !== "GET") this.#open++;
    const token = head.match(/^authorization: Bearer (\S+)|[?&]access_token=([^& ]+)/im);
    return { method, path, since: this.#changes, token: token?.[1] ?? token?.[2] };
  }

  /** Its answer. Without status: server is gone. */
  hears(request, got) {
    const { method, path, token, since, status, body } = request;
    if (method !== "GET") this.#open--;
    const who = claims(token);
    const line = `${method} ${path.replace(/(token=|code=|files\/).*/i, "$1...")}`;
    // whose: begin of its device's id
    this.note(`${status ?? "no answer"} ${line}${who ? ` (${who.device?.slice(0, 4) ?? "page"})` : ""}`);
    const [, api, ...words] = path.split("?")[0].split("/");
    const answer = json(got);
    if (status >= 400 && !ASKED_IN_VAIN.test(line)) {
      const refusal = `${status} ${line}`;
      const isExcused = () => this.#isExcused(request, words, answer);
      if (this.isRandom) {
        // what excuses it may be answered later: that waits for disk
        if (!isExcused()) this.#doubts.push(() => (isExcused() ? [] : [refusal]));
      } else if (!this.#known.some((begin) => refusal.startsWith(begin))) this.refused.push(refusal);
    }
    if (api !== "api" || !who) return;
    this.odd.push(...itemsIn(answer).filter((item) => !isBlob(item)).map((item) => `not one blob, ${line}: ${JSON.stringify(item)}`));
    const [kind, id] = words;
    if (method === "DELETE" && kind === "devices" && status < 300) this.#ended.set(id, this.endings(id) + 1);

    if (status < 300 && !this.#people.has(who.sub)) this.#people.set(who.sub, { tokens: new Set() });
    const person = this.#people.get(who.sub);
    if (!person) return;
    if (status < 300) {
      person.tokens.delete(token);
      person.tokens.add(token);
    }
    if (kind === "sync" && status === 200) {
      const there = new Vault(answer.ciphers, answer.folders);
      if (!person.vault) person.vault = there;
      else if (!this.#open && since === this.#changes) this.#compare(person, there, line);
    }
    if (method === "GET" || !/^(ciphers|folders)$/.test(kind) || !person.vault) return;
    // half a request: server cannot have done it
    if (!status && body) person.vault.unsure.push([method, words, json(body)]);
    if (!(status < 300)) return;
    this.#tells(() => person.vault.change(method, words, json(body), answer));
    const look = this.#look(person, line).finally(() => this.#looks.delete(look));
    this.#looks.add(look);
  }

  /** Request that model does not know is odd too. */
  #tells(work) {
    try {
      work();
    } catch (e) {
      this.odd.push(e.message);
    }
  }

  endings = (device) => this.#ended.get(device) ?? 0;

  /** In random use. */
  #isExcused({ method, token, status, body }, [kind, id], answer) {
    if (/^This server does not support|^This code is not valid/.test(answer?.message)) return true;
    // app asked while it was being signed out, and had thrown its token away already
    if (status === 503 && !token) return true;
    // two devices let the same one in
    if (kind === "auth-requests") return true;
    const who = claims(token);
    const renewed = !who && new URLSearchParams(String(body)).get("refresh_token");
    const device = who?.device ?? (renewed && Buffer.from(renewed, "base64url").toString("hex", 16, 32).replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-"));
    if (this.#ended.has(device)) return true;
    const { items, folders } = this.#people.get(who?.sub)?.vault ?? {};
    if (!items || !/^(ciphers|folders)$/.test(kind)) return false;
    const { folderId, lastKnownRevisionDate: base } = json(body) ?? {};
    if (id === "move") return !folders.has(folderId);
    if (!items.has(id)) return !folders.has(id);
    return method === "PUT" && base && seconds(base) !== items.get(id).revision;
  }

  /** Right after a change, server shows it. */
  async #look(person, line) {
    const now = ++this.#changes;
    const there = await this.#shown(person).catch(() => undefined);
    // server is gone, or more happens meanwhile: next look sees this too
    if (there && !this.#open && now === this.#changes) this.#compare(person, there, `after ${line}`);
  }

  #compare(person, there, when) {
    this.#tells(() => person.vault.learn(there));
    const wrong = differences(person.vault, there);
    if (!wrong.length) return;
    this.odd.push(`${when}: ${wrong.join("; ")}`);
    person.vault = there; // said once
  }

  /** Vault of person as server shows it. */
  async #shown({ tokens }) {
    for (const token of [...tokens].reverse()) {
      const [ciphers, folders] = await Promise.all(["ciphers", "folders"].map((what) => this.get(what, token)));
      if (ciphers && folders) return new Vault(ciphers.data, folders.data);
    }
    throw new Error("nobody is signed in who could show this vault");
  }

  /** Every request has its answer. */
  async #rest() {
    for (const end = Date.now() + LATE; this.#open && Date.now() < end; ) await delay(50);
    await Promise.all(this.#looks);
  }

  /** Each app comes to keep what server has by itself. */
  async agree() {
    await this.#rest();
    for (const end = Date.now() + LATE; ; await delay(200)) {
      const wrong = [];
      for (const [app, who, copy] of await this.copies()) {
        const person = this.#people.get(who);
        if (person) wrong.push(...differences(await this.#shown(person), copy, { isCopy: true }).map((what) => `${app}: ${what}`));
      }
      if (!wrong.length) return;
      assert.ok(Date.now() < end, `not every app keeps what the server has:\n${wrong.join("\n")}`);
    }
  }

  /** What must hold once apps are at rest. */
  async judge() {
    await this.#rest();
    assert.deepEqual([...this.refused, ...this.#doubts.flatMap((look) => look())], [], "no request was refused");
    if (this.isInStep) await this.agree();
    // also on disk
    if (this.#people.size) await this.restart();
    for (const person of this.#people.values()) if (person.vault) this.#compare(person, await this.#shown(person), "after a restart");
    assert.deepEqual(this.odd, [], "nothing odd happened");
  }

  /** Refusals, or odd things, that must have come: taken off their list. `andMore`: app may ask again until test ends. */
  expect(line, { andMore } = {}) {
    if (andMore) this.#known.push(line);
    const came = [this.refused, this.odd].map((list) => {
      const others = list.filter((each) => !each.startsWith(line));
      return list.splice(0, Infinity, ...others).length - others.length;
    });
    assert.notDeepEqual(came, [0, 0], `no ${line}, only ${[...this.refused, ...this.odd]}`);
  }
}
