// What random use (fuzz.mjs) needs of each app. A driver opens its app, signed in, and returns:
//
//   look      what a person could press or fill in now, and where that is
//   click, write, back
//   isOut     whether nobody is signed in on that screen
//   device    its id (default: nobody asks why it is signed out)
//   enter     signs in
//   again     starts app after an error
//   finish    has all that others did
//   wholes    what a person does in one go, and raw clicks hardly ever do. One every `gap` seconds or so.
//   avoids    what it never presses
//   types     whether it can write a text (default all)
//   isStill   its look is of a screen at rest
import { readFileSync } from "node:fs";
import { DEVICE, ORIGIN, OUTSIDE, askToEnter, chooseServer, passkey } from "./world.mjs";

export const EMAIL = "joe@example.org";
export const TEXTS = ["Bank", "Mail", "你好", "Zoë 🦉", "O'Reilly & <b>Söhne</b>", " two  spaces ", "שלום", '"\\"', "null", "0", "a,b;c\td", "../../x", "x".repeat(300)];

/** Runs in page. */
function look() {
  const CONTROLS = "a[href], button, input, select, textarea, ng-select, [role=button], [role=link], [role=option], [role=menuitem], [role=tab], [role=switch]";
  const controls = [...document.querySelectorAll(CONTROLS)].flatMap((e) => {
    const { x, y, width, height } = e.getBoundingClientRect();
    const at = { x: x + width / 2, y: y + height / 2 };
    const top = width && height && document.elementFromPoint(at.x, at.y);
    if (!top || !(e.contains(top) || top.contains(e)) || e.disabled || e.ariaDisabled === "true") return [];
    const label = e.labels?.[0]?.innerText || e.ariaLabel || e.title || e.innerText || e.placeholder || e.getAttribute("formcontrolname") || e.id || "";
    const writes = e.matches("textarea, input:not([type=checkbox], [type=radio], [type=file], [type=button], [type=submit], [type=range])") && !e.readOnly;
    return [{ ...at, writes, isEmpty: writes && !e.value, isNeeded: writes && !e.value && /required/.test(label), kind: e.getAttribute("formcontrolname") ?? e.type, name: label.trim().replace(/\s+/g, " ").slice(0, 50) }];
  });
  const overlay = document.querySelector(".cdk-overlay-container, dialog[open]")?.childElementCount ? " dialog" : "";
  return { place: location.hash.replace(/\?.*|[\da-f]{8}-[\da-f-]{27}/g, "") + overlay, controls };
}

/** App whose screen a browser draws. `page`: gives its page now. */
const drawn = (page) => ({
  look: async () => (await page()).evaluate(look),
  click: async ({ x, y }) => (await page()).mouse.click(x, y),
  write: async ({ x, y }, text) => {
    const { mouse, keyboard } = await page();
    await mouse.click(x, y, { clickCount: 3 });
    await keyboard.insertText(text);
  },
});

/** Extension, in windows of its own: it closes them when it signs out. Its browser's first tab stays empty. */
async function extension(w, name, random) {
  const pick = (list) => list[Math.floor(random() * list.length)];
  const home = await w.browser();
  // links to help and to websites
  home.page.context().on("page", (page) => page.waitForURL(/^(https?|chrome-error):/, { timeout: 5000 }).then(() => page.close()).catch(() => {}));
  let popup;
  const open = async () => {
    await popup?.page.close().catch(() => {});
    popup = await home.window();
    popup.page.on("filechooser", (dialog) => dialog.setFiles(w.file("plan.txt")).catch(() => {}));
  };
  const again = async () => {
    await open();
    popup.page.setDefaultTimeout(4000);
    await popup.open("");
  };
  const enter = async () => {
    await open();
    await popup.enterAgain(EMAIL);
    popup.page.setDefaultTimeout(4000);
  };
  await enter();
  /** Any on this screen. */
  const row = async (screen) => {
    await popup.open(screen);
    await popup.page.locator("bit-item").first().waitFor();
    return pick((await popup.page.locator("bit-item").allInnerTexts()).map((text) => text.trim().split("\n")[0]));
  };
  const folder = () => row("/folders");
  let n = 0;
  return {
    kind: "extension", name, again, enter, ...drawn(() => popup.page),
    device: () => popup.device(),
    isOut: ({ place }) => OUTSIDE.test(place),
    back: () => popup.open(pick(["", "/tabs/vault", "/tabs/settings"])),
    // what takes too many clicks in the right order
    gap: 5,
    wholes: {
      "edits an item": async () => {
        await popup.view(await row("/tabs/vault"));
        await popup.press("Edit");
        await popup.page.getByLabel(/Item name/).fill(`${pick(TEXTS)} ${++n}`);
        await popup.save("Item saved");
      },
      "puts an item in a folder": async () => {
        await popup.view(await row("/tabs/vault"));
        await popup.press("Edit");
        await popup.page.locator("bit-select[formcontrolname=folderId]").click();
        await popup.page.getByRole("option").last().click();
        await popup.save("Item saved");
      },
      "attaches a file": async () => popup.attach(await row("/tabs/vault"), w.file("plan.txt")),
      "restores or erases an item": async () => {
        await popup.choose(await row("/trash"), pick(["Restore", "Delete forever"]), "/trash");
        await popup.answer("Yes").catch(() => {});
      },
      "makes a folder": async () => {
        await popup.add("Folder", `${name} ${++n}`);
        await popup.save("Folder saved");
      },
      "renames a folder": async () => popup.renameFolder(await folder(), `${name} ${++n}`),
      "deletes a folder": async () => popup.deleteFolder(await folder()),
      "imports": async () => {
        const folders = [{ id: "11111111-1111-4111-8111-111111111111", name: `${name} ${++n}` }];
        const items = TEXTS.slice(0, 3).map((text, i) => ({ type: 2, name: `${text} ${n}`, folderId: i ? folders[0].id : null, favorite: i === 1, secureNote: { type: 0 } }));
        await popup.import(JSON.stringify({ encrypted: false, folders, items }), random() < 0.5 ? { folder: (await folder()).trim() } : {});
        await popup.reads("were imported");
      },
    },
    finish: async () => {
      await enter();
      popup.page.setDefaultTimeout(20_000);
      await popup.syncNow();
    },
  };
}

/** Desktop app. Signed out from afar, it ends its own window and opens another. */
async function desktop(w, name) {
  const find = await w.desktop();
  let page = await find();
  const again = async () => {
    page = await find();
    page.setDefaultTimeout(4000);
    page.on("filechooser", (dialog) => dialog.setFiles(w.file("plan.txt")).catch(() => {}));
  };
  const enter = async () => {
    await page.reload();
    await chooseServer(page);
    await askToEnter(page, EMAIL);
    await page.waitForURL(/#\/vault/, { timeout: 20_000 });
  };
  await enter();
  await again();
  return {
    kind: "desktop", name, again, enter, ...drawn(() => page),
    device: async () => JSON.parse(readFileSync(w.file("desktop/Bitwarden/data.json")))[DEVICE],
    isOut: ({ place }) => OUTSIDE.test(place),
    back: () => page.keyboard.press("Escape"),
    gap: 10,
    wholes: {
      "puts several items in a folder": async () => {
        const boxes = page.locator("input[type=checkbox]");
        await boxes.nth(1).check();
        await boxes.nth(2).check();
        await page.getByRole("button", { name: "Add to folder", exact: true }).last().click();
        const dialog = page.locator(".cdk-overlay-container");
        await dialog.locator("bit-select").click();
        await page.getByRole("option").last().click();
        await dialog.getByRole("button", { name: "Save" }).click();
      },
    },
    // it syncs when somebody signs in
    finish: async () => {
      await again();
      await enter();
    },
  };
}

/** Account page, beside the one that lets devices in. */
async function account(w, name) {
  const joe = await w.browser();
  await joe.provider({ saved: passkey });
  const { page } = joe;
  page.setDefaultTimeout(4000);
  page.on("dialog", (dialog) => dialog.accept());
  page.on("filechooser", (dialog) => dialog.setFiles(w.file("plan.txt")).catch(() => {}));
  const enter = () => joe.signInToPage();
  await enter();
  return {
    kind: "page", name, enter, again: enter, ...drawn(() => page),
    isOut: ({ controls }) => controls.some(({ name }) => /^Sign in$/.test(name)),
    back: () => page.goBack(),
    // costs that app ten seconds each time
    avoids: /^Sign out ./,
    gap: 30,
    wholes: {
      "signs a device out": async () => {
        await page.goto(`${ORIGIN}/#`);
        await page.getByRole("button", { name: /^Sign out ./ }).last().click();
      },
    },
    finish: async () => {},
  };
}

/** Android app. It hears nothing by itself in an emulator: it syncs at the end. */
async function android(w, name, random) {
  const pick = (list) => list[Math.floor(random() * list.length)];
  const phone = await w.android();
  const PIN = "4321";
  const signIn = async () => {
    await phone.asksToEnter(EMAIL);
    await phone.choosePin(PIN);
    await phone.tap("#VaultTab");
  };
  await phone.chooseServer();
  await signIn();
  const shows = (parts, what) => parts.some(({ words }) => words.includes(what));
  /** Second time: leaves what is open there. */
  const home = () => phone.tap("#VaultTab", "#VaultTab");
  const openLogin = async () => {
    await home();
    await phone.tap("#LoginFilter");
    await phone.see("#VaultItemCell");
    const { x, y } = pick((await phone.parts()).filter(({ words }) => words.includes("#VaultItemCell")));
    await phone.shell(`input tap ${x} ${y}`);
  };
  phone.patience = 6000;
  let n = 0;
  return {
    kind: "android", name, isStill: true, types: (text) => /^[ -~]+$/.test(text),
    look: async () => {
      const parts = await phone.parts();
      const title = parts.find(({ words }) => words.includes("#PageTitleLabel"))?.text ?? "";
      const place = !parts.some(({ app }) => app === "com.x8bit.bitwarden") ? "elsewhere" : shows(parts, "#PinEntry") ? "locked" : shows(parts, "#ContinueButton") ? "login" : ` ${title}`;
      const controls = parts.filter(({ writes, presses }) => writes || presses).map(({ x, y, writes, text, words, inside }) => (
        { x, y, writes, isEmpty: writes && !text, kind: words.find((word) => word.startsWith("#")) ?? "", name: inside.join(" ").slice(0, 50) }));
      return { place, controls };
    },
    click: ({ x, y }) => phone.shell(`input tap ${x} ${y}`),
    // 113 29: Ctrl A
    write: ({ x, y }, text) => phone.shell(`input tap ${x} ${y}; input keycombination 113 29; input text '${text.replaceAll(" ", "%s").replaceAll("'", String.raw`'\''`)}'`),
    isOut: ({ place }) => /^(elsewhere|locked|login)$/.test(place),
    enter: async () => {
      const parts = await phone.parts();
      if (shows(parts, "#PinEntry")) await phone.unlock(PIN);
      else if (shows(parts, "#ContinueButton")) await signIn();
      else await phone.start();
    },
    again: () => phone.start(),
    back: () => phone.shell("input keyevent BACK"),
    // each costs a minute, changes language, or leaves app
    avoids: /LogOut|Log out|DeleteAccount|LanguageChooser|VaultTimeout|UnlockWithPin|LaunchUri/,
    gap: 10,
    wholes: {
      "adds a login": async () => {
        await home();
        await phone.tap("#AddItemButton", "Login");
        if (shows(await phone.parts(), "#AcceptAlertButton")) await phone.tap("#AcceptAlertButton");
        await phone.type("#ItemNameEntry", `phone${++n}`);
        await phone.tap("#SaveButton");
      },
      "edits a login": async () => {
        await openLogin();
        await phone.tap("#EditItemButton");
        await phone.type("#ItemNameEntry", `x${++n}`);
        await phone.tap("#SaveButton");
      },
      "deletes a login": async () => {
        await openLogin();
        await phone.tap("#HeaderBarOptionsButton", "Delete", "#AcceptAlertButton");
      },
    },
    finish: async () => {
      phone.patience = 20_000;
      await phone.start();
      await phone.unlock(PIN);
      await phone.sync();
      await phone.see("Syncing complete");
    },
  };
}

export const DRIVERS = { laptop: extension, tablet: extension, desktop, page: account, phone: android };
