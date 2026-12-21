# Nuthatch

An unofficial, self-hosted Bitwarden server, unlocked with passkeys. It has no master password, and the rules that protect a vault are checked by machine.

Nuthatch is at the design stage. This repository holds a model of the server and the proofs about it. There is no server to run yet, so keep your passwords where they are.

## What it is for

A Bitwarden vault is encrypted on your device, and the server only stores it. The server still decides who may sign in, which device may join, and which of two conflicting edits wins. Nuthatch keeps that part small enough to prove, for people who host a vault for themselves or a few others.

## How you will use it

- Create an account with a passkey. There is no password to choose or remember.
- Sign in to the browser extension in Chrome, Edge and other Chromium browsers with that passkey.
- Add a phone, the desktop app, Firefox or Safari by approving it from a device that is already signed in.
- Unlock the phone apps with Face ID or a fingerprint.

You will need a passkey provider that supports WebAuthn PRF. Register two passkeys from different providers: if you lose every passkey, the vault is gone.

## What it leaves out

Organizations, Send, emergency access, single sign-on, website icons and attachments are not supported. Neither is the Bitwarden command-line app, which cannot unlock a vault with a passkey. Passkeys and one-time codes you save for other websites are ordinary vault items and will work.

## What is proved

[`model/core.rs`](model/core.rs) describes every request the server answers. [Verus](https://github.com/verus-lang/verus) proves these statements about it:

- What you see depends only on your own requests, whatever other users do.
- A session starts only with a valid passkey, a device's refresh secret, or a request that one of your signed-in devices approved. A passkey response and an approval each work once.
- Changing passkeys or vault keys takes a passkey used in the last two minutes. The last passkey cannot be removed.
- Removing a passkey or rotating the vault keys ends every earlier session.
- When two devices edit the same version of an item, the second edit is refused.
- Rotating the vault keys replaces every item and every passkey's copy of the key, or changes nothing.

These are proofs about a model. They do not cover networking, storage, timing, or the Bitwarden apps, and they assume that signatures and random numbers do their job. A server taken over by an attacker could still withhold data or serve an old copy of it.

To check them, install Verus `0.2026.12.06.d8ac11a` and run:

```bash
VERUS=/path/to/verus model/check.sh
```

The script also removes one rule at a time and confirms that a proof then fails.

## The name

The red-breasted nuthatch, *Sitta canadensis*, hides seeds under bark and smears resin around the entrance to its nest to keep others out.

## Contributing

The rules every change follows are in [AGENTS.md](AGENTS.md).

Not affiliated with Bitwarden, Inc. MIT licensed.
