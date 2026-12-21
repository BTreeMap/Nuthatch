import {
  NoPrf, createPasskey, makeAccount, phrase, sealTo, start, touchPasskey, unwrap, wrapFor,
} from "./vault.js";

const $ = (id) => document.getElementById(id);
const show = (id) => ["join", "enter", "home"].forEach((s) => ($(s).hidden = s !== id));
const invite = new URLSearchParams(location.hash.slice(1)).get("invite");

/** This page as a device: in the account while the page is open. */
const device = crypto.randomUUID();
/** Signed in: access token, vault key, email, time of the last passkey touch. Gone with the page. */
let session;

class Refused extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function call(method, path, body) {
  const headers = {};
  if (session) headers.authorization = `Bearer ${session.token}`;
  if (body && !(body instanceof URLSearchParams)) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(body);
  }
  const r = await fetch(path, { method, headers, body, cache: "no-store" });
  const text = await r.text();
  if (!r.ok) throw new Refused(r.status, text ? JSON.parse(text).message : "The server did not answer.");
  return text ? JSON.parse(text) : undefined;
}

function note(text) {
  $("note").textContent = text ?? "";
  $("note").hidden = !text;
  if (text) $("note").scrollIntoView({ block: "nearest" });
}

const NO_PRF =
  "This passkey cannot hold a vault key, because its provider does not support the PRF extension. Nothing was saved here, so you can delete that passkey. Try one from iCloud Keychain, Google Password Manager, 1Password, Bitwarden, or a recent security key.";

/** Runs a button's work, once at a time, and says what went wrong. */
async function run(button, work) {
  note();
  button.disabled = true;
  try {
    await work();
  } catch (e) {
    if (e instanceof NoPrf) note(NO_PRF);
    else if (e.name === "NotAllowedError") note("The passkey prompt was closed. Nothing changed.");
    else if (e.name === "InvalidStateError") note("That provider already holds a passkey for this vault. Use a different one.");
    else if (e instanceof Refused && e.status === 401 && session) signedOut("Your session has ended. Sign in again.");
    else note(e.message);
  } finally {
    button.disabled = false;
  }
}

async function signIn(id, touched) {
  if (!touched) {
    const { options } = await call("GET", "identity/accounts/webauthn/assertion-options");
    touched = await touchPasskey(options, id);
  }
  const got = await call("POST", "identity/connect/token", new URLSearchParams({
    grant_type: "webauthn",
    scope: "api offline_access",
    client_id: "web",
    deviceType: "9",
    deviceIdentifier: device,
    deviceName: "This page",
    deviceResponse: JSON.stringify(touched.answer),
  }));
  session = {
    token: got.access_token,
    vaultKey: unwrap(got.UserDecryptionOptions.WebAuthnPrfOption, touched.key),
    touched: Date.now(),
  };
}

/** The server wants a passkey touch under two minutes old for this. */
async function recently() {
  if (Date.now() - session.touched > 100_000) await signIn();
}

function signedOut(why) {
  session = undefined;
  $("who").textContent = "";
  $("leave").hidden = true;
  show("enter");
  note(why);
}

async function home() {
  session.email = (await call("GET", "api/accounts/profile")).email;
  $("who").textContent = session.email;
  $("leave").hidden = false;
  $("address").textContent = location.origin;
  await lists();
  show("home");
}

function row(list, title, detail, acts) {
  const li = $("row").content.cloneNode(true);
  li.querySelector("strong").textContent = title;
  li.querySelector("span").textContent = detail;
  for (const [label, work, kind = "quiet"] of acts) {
    const button = document.createElement("button");
    button.textContent = label;
    button.className = kind;
    button.onclick = () => run(button, work);
    li.querySelector(".acts").append(button);
  }
  list.append(li);
}

const day = (date) => new Date(date).toLocaleDateString(undefined, { dateStyle: "medium" });

async function lists() {
  const [passkeys, devices] = await Promise.all([call("GET", "api/webauthn"), call("GET", "api/devices")]);
  $("second").hidden = passkeys.data.length > 1;
  $("passkeys").replaceChildren();
  for (const p of passkeys.data) {
    const remove = async () => {
      if (!confirm("Remove this passkey? Every device signs out, and you sign in again with another passkey.")) return;
      await recently();
      await call("DELETE", `api/webauthn/${p.id}`);
      signedOut("The passkey is removed and every device is signed out.");
    };
    row($("passkeys"), p.name, `Added ${day(p.creationDate)}`, passkeys.data.length > 1 ? [["Remove", remove]] : []);
  }
  $("devices").replaceChildren();
  for (const d of devices.data.filter((d) => d.identifier !== device)) {
    const out = async () => {
      await call("DELETE", `api/devices/${d.id}`);
      await lists();
    };
    row($("devices"), d.name || "Unnamed device", `Since ${day(d.creationDate)}`, [["Sign out", out]]);
  }
  await asks();
}

let shown = "";
async function asks() {
  const { data } = await call("GET", "api/auth-requests/pending");
  const now = data.map((a) => a.id).join();
  if (now === shown && $("asks").childElementCount === data.length) return;
  shown = now;
  const rows = await Promise.all(data.map(async (a) => [a, await phrase(session.email, a.publicKey)]));
  $("asks").replaceChildren();
  for (const [a, words] of rows) {
    const answer = (requestApproved) => async () => {
      const key = requestApproved ? sealTo(a.publicKey, session.vaultKey) : "";
      await call("PUT", `api/auth-requests/${a.id}`, { deviceIdentifier: device, key, requestApproved });
      await lists();
      // the device signs in on its own a moment later
      setTimeout(() => session && lists().catch(() => {}), 5000);
    };
    row($("asks"), a.requestDeviceType, words, [["Deny", answer(false)], ["Approve", answer(true), ""]]);
  }
}

// Passkeys are named by hand: providers do not tell their names reliably.
const named = () => prompt("Name this passkey, such as where it is kept:", "")?.trim().slice(0, 50) || "Passkey";

async function join() {
  const email = $("email").value;
  await start();
  const { options, userId } = await call("POST", "api/join/options", { invite, email });
  const made = await createPasskey(options);
  note("Now confirm with the same passkey once more, so that it can lock the vault.");
  const { options: ask } = await call("GET", "identity/accounts/webauthn/assertion-options");
  const touched = await touchPasskey(ask, made.id);
  const { vaultKey, keys } = await makeAccount(userId);
  await call("POST", "api/join", {
    invite, email, keys,
    passkey: { registration: made.registration, name: "First passkey", ...wrapFor(touched.key, vaultKey) },
  });
  history.replaceState(null, "", location.pathname);
  await signIn(undefined, touched);
  note();
  await home();
}

async function add() {
  await recently();
  const { options } = await call("POST", "api/webauthn/options");
  const made = await createPasskey(options);
  note("Now confirm with the new passkey once more, so that it can open the vault.");
  const { options: ask } = await call("GET", "identity/accounts/webauthn/assertion-options");
  const { key } = await touchPasskey(ask, made.id);
  await call("POST", "api/webauthn", {
    registration: made.registration, name: named(), ...wrapFor(key, session.vaultKey),
  });
  await lists();
  note("The passkey is added.");
}

const gone = () =>
  fetch(`api/devices/${device}`, {
    method: "DELETE", keepalive: true, headers: { authorization: `Bearer ${session.token}` },
  });

$("join").querySelector("form").onsubmit = (e) => {
  e.preventDefault();
  run(e.submitter, join);
};
$("signin").onclick = (e) => run(e.target, async () => {
  await start();
  await signIn();
  await home();
});
document.querySelectorAll("[data-do=add]").forEach((b) => (b.onclick = () => run(b, add)));
$("leave").onclick = (e) => run(e.target, async () => {
  await gone();
  signedOut();
});
$("erase").onclick = (e) => run(e.target, async () => {
  if (!confirm(`Delete the vault of ${session.email} and everything in it?`)) return;
  await recently();
  await call("DELETE", "api/accounts");
  signedOut("The vault is deleted.");
});
addEventListener("pagehide", () => session && gone());
setInterval(() => session && !document.hidden && asks().catch(() => {}), 3000);

$("asks").dataset.none = "No device is asking to join.";
$("devices").dataset.none = "No app is signed in yet.";
show(invite ? "join" : "enter");
if (!window.PublicKeyCredential) note("This browser has no passkeys. Use a current version of Chrome, Edge, Firefox or Safari.");
