// Model of the server: what each vault must be after all that apps asked for and were told. Written from what apps expect,
// never from server's code. World holds against it what the server has, and against that what each app keeps.

/** Some apps cut dates to these. */
const seconds = (date) => (date ? Math.floor(Date.parse(date) / 1000) : undefined);
const fileOf = (id, { fileName, key, size }) => `${id} ${fileName} ${key} ${size}`;
/** Item as request, answer and app's own copy have it. */
const itemOf = (c) => ({
  type: c.type, key: c.key, data: c.data, reprompt: c.reprompt ?? 0, folderId: c.folderId ?? null, favorite: Boolean(c.favorite),
  isDeleted: Boolean(c.deletedDate), isArchived: Boolean(c.archivedDate), created: seconds(c.creationDate), revision: seconds(c.revisionDate),
  // request has something else under this name
  files: Array.isArray(c.attachments) ? c.attachments.map((file) => fileOf(file.id, file)).sort() : [],
});
/** Some wrap it, Android under a name of its own. */
const cipherIn = (sent) => sent.cipher ?? sent.Cipher ?? sent;
const MARKS = { delete: { isDeleted: true }, restore: { isDeleted: false }, archive: { isArchived: true }, unarchive: { isArchived: false } };

export class Vault {
  /** imported: apps are not told their ids */
  imported = [];
  /** requests that never had an answer */
  unsure = [];

  constructor(ciphers = [], folders = []) {
    this.items = new Map(ciphers.map((c) => [c.id, itemOf(c)]));
    this.folders = new Map(folders.map((f) => [f.id, f.name]));
  }

  /** Server has done this. `words`: of path after `/api`. `got`: its answer. */
  change(method, words, sent, got) {
    const [kind, id, verb, file] = words;
    const { items, folders } = this;
    /** `how`: what is new. Unless it says so itself, server gives item another revision, which `learn` finds out. */
    const change = (ids, how) => ids.filter((each) => items.has(each)).forEach((each) => items.set(each, { ...items.get(each), revision: undefined, ...how(items.get(each)) }));
    /** In no folder, if it is gone. */
    const place = (folder) => (folders.has(folder) ? folder : null);
    const what = `${method} ${words.map((word) => (/^[\da-f-]{36}$/.test(word) ? "*" : word)).join("/")}`;
    switch (what) {
      case "POST folders": case "PUT folders/*":
        return void folders.set(got.id, sent.name);
      // app is not told of new revisions here, nor when many items move
      case "DELETE folders/*":
        folders.delete(id);
        return change([...items.keys()], ({ folderId, revision }) => ({ folderId: place(folderId), revision }));
      case "PUT ciphers/move":
        return change(sent.ids, ({ revision }) => ({ folderId: sent.folderId ?? null, revision }));
      case "POST ciphers": case "POST ciphers/create": {
        const { creationDate, revisionDate } = got;
        const item = itemOf({ ...cipherIn(sent), creationDate, revisionDate });
        return void items.set(got.id, { ...item, folderId: place(item.folderId) });
      }
      case "POST ciphers/import": {
        // folder that is there already is named by id
        const into = sent.folders.map(({ id, name }) => (folders.has(id) ? { folderId: id } : { folder: name }));
        const link = new Map(sent.folderRelationships.map(({ key, value }) => [key, into[value]]));
        this.imported.push(...into.filter(({ folder }) => folder).map(({ folder }) => ({ name: folder })));
        this.imported.push(...sent.ciphers.map((c, i) => ({ item: { ...itemOf(c), folderId: link.get(i)?.folderId ?? null }, folder: link.get(i)?.folder })));
        return;
      }
      case "PUT ciphers/*":
        return change([id], ({ isDeleted, isArchived, created, files }) => {
          const item = itemOf({ ...sent, revisionDate: got.revisionDate });
          return { ...item, folderId: place(item.folderId), isDeleted, isArchived, created, files };
        });
      case "PUT ciphers/*/partial":
        return change([id], () => ({ folderId: place(sent.folderId), favorite: sent.favorite }));
      case "PUT ciphers/*/delete": case "PUT ciphers/*/restore": case "PUT ciphers/*/archive": case "PUT ciphers/*/unarchive":
        return change([id], () => MARKS[verb]);
      case "PUT ciphers/delete": case "PUT ciphers/restore": case "PUT ciphers/archive": case "PUT ciphers/unarchive":
        return change(sent.ids, () => MARKS[id]);
      case "DELETE ciphers/*":
        return void items.delete(id);
      case "DELETE ciphers":
        return sent.ids.forEach((each) => items.delete(each));
      // asked again after a lost answer, it is the same file
      case "POST ciphers/*/attachment/v2":
        return change([id], ({ files }) => ({ files: [...new Set([...files, fileOf(got.attachmentId, { ...sent, size: sent.fileSize })])].sort() }));
      case "DELETE ciphers/*/attachment/*":
        return change([id], ({ files }) => ({ files: files.filter((each) => !each.startsWith(file)) }));
      case "POST ciphers/*/attachment/*": // contents
      case "DELETE folders/": // extension offers this for "No folder"
        return;
      default:
        if (kind === "ciphers" || kind === "folders") throw new Error(`${what}: the model does not know this request`);
    }
  }

  /** Learns from `there`, which server has shown, what no answer told: dates, ids of what was imported, requests that had none. */
  learn(there) {
    const sealed = (name) => [...there.folders].find(([, each]) => each === name)?.[0];
    const written = (data) => [...there.items].find(([, each]) => each.data === data)?.[0];
    this.imported = this.imported.filter(({ name, item, folder }) => {
      const id = name ? sealed(name) : written(item.data);
      if (!id) return true;
      if (name) this.folders.set(id, name);
      else this.items.set(id, folder ? { ...item, folderId: sealed(folder) } : item);
      return false;
    });
    for (const [id, item] of this.items) for (const date of ["created", "revision"]) item[date] ??= there.items.get(id)?.[date];
    for (const [method, words, sent] of this.unsure.splice(0)) {
      const { data } = cipherIn(sent ?? {});
      const file = there.items.get(words[1])?.files.find((each) => each.includes(` ${sent?.fileName} ${sent?.key} `));
      const id = !data ? sealed(sent?.name) : words[1]?.length === 36 ? words[1] : written(data);
      const done = Object.assign(new Vault(), structuredClone({ ...this }));
      done.change(method, words, sent, { id, attachmentId: file?.split(" ")[0] });
      for (const [id, item] of done.items) for (const date of ["created", "revision"]) item[date] ??= there.items.get(id)?.[date];
      if (differences(done, there).length < differences(this, there).length) Object.assign(this, done);
    }
  }
}

/** Between what must be and what somebody has, in words. App's copy of an item in trash may have an older revision. */
export function differences(due, there, { isCopy } = {}) {
  const all = due.imported.map(({ name }) => `an imported ${name ? "folder" : "item"} is missing`);
  const compare = (kind, a, b, inside) => {
    for (const id of new Set([...a.keys(), ...b.keys()])) {
      if (!b.has(id)) all.push(`${kind} ${id} is missing`);
      else if (!a.has(id)) all.push(`${kind} ${id} should be gone`);
      else all.push(...inside(a.get(id), b.get(id)).map((what) => `${kind} ${id}: ${what}`));
    }
  };
  const text = (value) => JSON.stringify(value) ?? "";
  compare("item", due.items, there.items, (a, b) => Object.keys(a)
    .filter((name) => text(a[name]) !== text(b[name]) && !(isCopy && name === "revision" && a.isDeleted))
    .map((name) => `${name} is ${text(b[name]).slice(0, 80)}, not ${text(a[name]).slice(0, 80)}`));
  compare("folder", due.folders, there.folders, (a, b) => (a === b ? [] : ["another name"]));
  return all;
}
