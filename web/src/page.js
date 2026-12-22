import {
  NoPrf, createPasskey, makeAccount, phrase, sealTo, start, touchPasskey, unwrap, wrapFor,
} from "./vault.js";

const $ = (id) => document.getElementById(id);
const show = (id) => ["join", "enter", "home"].forEach((s) => ($(s).hidden = s !== id));
const link = new URLSearchParams(location.hash.slice(1));
const [invite, email] = [link.get("invite"), link.get("email") ?? ""];
/** Apps always offer single sign-on, and open this page for it. */
const sso = location.hash.startsWith("#/sso");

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
  const send = () => fetch(path, { method, headers, body, cache: "no-store" });
  const r = await send()
    // an extension that restarts, or a change of network, drops what is under way; reading twice is harmless
    .catch((e) => (method === "GET" ? send() : Promise.reject(e)))
    .catch(() => {
      throw new Error("The server did not answer. Check your connection and try again.");
    });
  const text = await r.text();
  if (r.ok) return text ? JSON.parse(text) : undefined;
  let message = `The server returned an error (HTTP ${r.status}). Try again later.`;
  // a proxy in between answers in HTML
  if (r.headers.get("content-type")?.startsWith("application/json")) message = JSON.parse(text).message;
  throw new Refused(r.status, message);
}

function note(text) {
  $("note").textContent = text ?? "";
  $("note").hidden = !text;
  if (text) $("note").scrollIntoView({ block: "nearest" });
}

const NO_PRF =
  "This passkey cannot encrypt a vault, because its provider does not support the WebAuthn PRF extension. Delete it at the provider and try another one, such as iCloud Keychain, Google Password Manager, 1Password, Bitwarden or a recent security key.";

/** Runs a button's work, once at a time, and says what went wrong. */
async function run(button, work) {
  note();
  button.disabled = true;
  try {
    await work();
  } catch (e) {
    if (e instanceof NoPrf) note(NO_PRF);
    else if (e.name === "NotAllowedError") note("The passkey prompt was closed or timed out. Try again.");
    else if (e.name === "InvalidStateError") note("This provider already has a passkey for your account. Choose another provider.");
    else if (e instanceof Refused && e.status === 401 && session) signedOut("Your session has expired. Sign in again.");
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

const oldest = (a, b) => a.creationDate.localeCompare(b.creationDate);

async function lists() {
  const [passkeys, devices] = await Promise.all([call("GET", "api/webauthn"), call("GET", "api/devices")]);
  $("second").hidden = passkeys.data.length > 1;
  $("passkeys").replaceChildren();
  for (const p of passkeys.data.sort(oldest)) {
    const remove = async () => {
      if (!confirm("Remove this passkey? This also signs out all your devices.")) return;
      await recently();
      await call("DELETE", `api/webauthn/${p.id}`);
      signedOut("The passkey is removed, and all your devices are signed out.");
    };
    row($("passkeys"), p.name, `Added ${day(p.creationDate)}`, passkeys.data.length > 1 ? [["Remove", remove]] : []);
  }
  $("devices").replaceChildren();
  for (const d of devices.data.filter((d) => d.identifier !== device).sort(oldest)) {
    const out = async () => {
      await call("DELETE", `api/devices/${d.id}`);
      await lists();
    };
    row($("devices"), d.typeName, `Signed in ${day(d.creationDate)}`, [["Sign out", out]]);
  }
  await asks();
}

let shown = "";
async function asks() {
  const { data } = await call("GET", "api/auth-requests/pending");
  data.sort(oldest);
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

async function code() {
  $("code").textContent = (await call("GET", "api/accounts/code")).code;
}
$("export").ontoggle = () => $("export").open && code().catch((e) => note(e.message));

// Passkeys are named by hand: providers do not tell their names reliably.
const named = () => prompt("Name this passkey, for example after its provider:", "")?.trim().slice(0, 50) || "Passkey";

async function join() {
  await start();
  const { options, userId } = await call("POST", "api/join/options", { invite, email });
  const made = await createPasskey(options);
  note("Use the same passkey once more. This time it encrypts your vault key.");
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
  note("Use the new passkey once more. This time it encrypts your vault key.");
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

$("create").onclick = (e) => run(e.target, join);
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
  if (!confirm(`Delete the account ${session.email} and everything in its vault?`)) return;
  await recently();
  await call("DELETE", "api/accounts");
  signedOut("Your account is deleted.");
});
addEventListener("pagehide", () => session && gone());
setInterval(() => {
  if (!session || document.hidden) return;
  asks().catch(() => {});
  if ($("export").open) code().catch(() => {});
}, 3000);

$("email").textContent = email;
show(invite ? "join" : "enter");
if (sso) note("This server does not support single sign-on. In the app, choose Log in with passkey or Log in with device.");
if (!window.PublicKeyCredential) note("This browser does not support passkeys. Open this page in another one.");
