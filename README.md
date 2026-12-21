# Nuthatch

An unofficial, self-hosted Bitwarden server, unlocked with passkeys. It has no master password, and the code that protects a vault is proved correct by machine.

A Bitwarden vault is encrypted on your device, and the server only stores it. The server still decides who may sign in, which device may join, and which of two conflicting edits wins. Nuthatch keeps that part small enough to prove, for people who host a vault for themselves or a few others.

**This is an early version.** The browser extension works, and a test signs in with it on every change. The phone and desktop apps have not been tried. Keep a copy of your passwords somewhere else.

## Run it

You need Docker, a hostname, and a proxy that ends TLS for it, such as Cloudflare Tunnel, Caddy or nginx. The proxy must pass WebSockets.

```bash
export NUTHATCH_ORIGIN=https://vault.example.org
export NUTHATCH_SERVER_SECRET=$(openssl rand -base64 33)   # write it down
docker compose up -d --build
docker compose exec nuthatch /nuthatch invite
```

Choose the hostname with care. Passkeys belong to it, so a vault cannot move to another one.

The last command prints a link that makes one account and works for seven days. Open it, enter an email address and create a passkey. Then add a second passkey from another provider: if you lose every passkey, the vault is gone.

Your passkey provider has to support the PRF extension of WebAuthn. The page tells you if it does not, before it stores anything.

| Variable | Meaning |
|---|---|
| `NUTHATCH_ORIGIN` | The address people type |
| `NUTHATCH_SERVER_SECRET` | At least 32 characters. Signs access tokens and invitations. A new one voids open invitations and can sign apps out; no data depends on it |
| `NUTHATCH_DATA` | Where the data goes, `/data` unless set |
| `NUTHATCH_LISTEN` | Address and port, port 8080 on every address unless set |

All data is in one file, `nuthatch.log`. To back it up, stop the server, copy the file, and start the server again. A restart takes less than a second.

## Connect the apps

In the app, choose **Self-hosted** and enter your address. In the extension for Chrome, Edge and other Chromium browsers, choose **Log in with passkey**.

Every other app joins by approval. Enter your email address, choose **Log in with device**, then open your server's address in a browser and approve the request there. Both screens show the same five words. If they differ, deny it.

| App | State |
|---|---|
| Extension 2026.10.1, Chromium | Tested on every change |
| Extension 2026.11.2, Chromium | Tested by hand. After sign-in the list sometimes keeps loading, a fault in the extension that Bitwarden has since fixed; **Sync now** in its settings ends it |
| Extension for Firefox and Safari, desktop, iOS, Android | Not tried |

Versions before 2026.10.1 are not supported.

## What it leaves out

Organizations, Send, emergency access, single sign-on, website icons and attachments are not supported. Neither is the Bitwarden command-line app, which cannot unlock a vault with a passkey. Changing the vault key is not possible yet. Passkeys and one-time codes you save for other websites are ordinary vault items and work.

## What is proved

[Verus](https://github.com/verus-lang/verus) proves these statements about the code that runs, in [`crates/core`](crates/core/src):

- What you see depends only on your own requests, whatever other users do.
- A session starts only with a valid passkey, a device's refresh secret, or a request that one of your signed-in devices approved. A passkey response and an approval each work once.
- Changing passkeys or vault keys, or deleting the account, takes a passkey used in the last two minutes. The last passkey cannot be removed.
- Removing a passkey ends every earlier session. Signing a device out ends its session at once.
- When two devices edit the same version of an item, the second edit is refused.
- An invitation makes one account.
- Reading the log back gives the state that was written, except for requests to join that nobody has answered.

The proofs assume that Verus, the Rust compiler, Rust's standard library and the cryptography in [AWS-LC](https://github.com/aws/aws-lc) are right. They do not cover the code around the core: HTTP, the passkey checks on what a browser sends, the files, and the account page. Nor do they cover the apps. A server taken over by an attacker could still withhold data, serve an old copy, or change the account page.

To check them, put Verus `0.2026.12.06.d8ac11a` on your `PATH` and run `scripts/check.sh`. It also removes one rule at a time and confirms that a proof then fails.

## What it costs to run

The image is 4 MB to download. The server is one thread and uses about 4 MB of memory plus the size of the vaults. A change is on disk before the app is told it succeeded.

These are times on the server's processor for one request, on a shared 2-core virtual machine. The floor is a loop that makes the same system calls and does nothing else.

| Request | Server | Floor |
|---|---|---|
| Ask whether anything changed | 7 µs | 5 µs |
| Change an item | 40 µs | 31 µs |
| Change an item, 64 at once | 12 µs | 6 µs |
| Full sync of 500 items (580 KB) | 220 µs | 86 µs |

`cargo bench --target x86_64-unknown-linux-musl` repeats the measurement on the build the image uses.

## The name

The red-breasted nuthatch, *Sitta canadensis*, hides seeds under bark and smears resin around the entrance to its nest to keep others out.

## Contributing

The rules every change follows are in [AGENTS.md](AGENTS.md).

Not affiliated with Bitwarden, Inc. MIT licensed. The account page includes [Bitwarden's SDK](https://github.com/bitwarden/sdk-internal), which is GPL-3.0.
