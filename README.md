# Nuthatch

Nuthatch is an unofficial, self-hosted Bitwarden server. It uses passkeys instead of a master password, and its core is verified with [Verus](https://github.com/verus-lang/verus).

Bitwarden apps encrypt a vault before they send it, so the server stores ciphertext. The server still decides who can sign in, which devices can join, and which of two conflicting edits is kept. In Nuthatch a small core makes these decisions, and its properties are proved on the code that runs. The data is kept in PostgreSQL. It is meant for one person or a small group.

This is an early version. Keep a copy of your passwords elsewhere.

## Installation

Nuthatch needs Docker, a hostname, and a reverse proxy that terminates TLS and forwards WebSockets, such as Cloudflare Tunnel, Caddy or nginx. The server speaks plain HTTP/1.1 on port 8080. The proxy also limits how large an attachment can be: nginx refuses requests over 1 MB unless `client_max_body_size` is raised, and Cloudflare refuses those over 100 MB on its free plan.

```bash
export NUTHATCH_ORIGIN=https://vault.example.org
export NUTHATCH_SERVER_SECRET=$(openssl rand -base64 33)   # keep a copy
docker compose up -d --build
docker compose exec nuthatch /nuthatch invite
```

The last command prints an invitation link for one account, valid for 7 days. Open it, enter an email address and create a passkey. The passkey provider must support the WebAuthn PRF extension; the page reports an error if it does not. Then add a second passkey from another provider. If every passkey is lost, the vault cannot be recovered.

Passkeys are bound to the hostname, so it cannot be changed later.

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL 18 or later, as `postgres://user:password@host:5432/database` |
| `NUTHATCH_ORIGIN` | Public URL |
| `NUTHATCH_SERVER_SECRET` | At least 32 characters. Signs access tokens and invitations. Changing it invalidates open invitations and can sign apps out; stored data does not depend on it |
| `NUTHATCH_ICONS` | Where apps get website icons (default: `https://icons.bitwarden.net`), or `off` |
| `NUTHATCH_LISTEN` | Listen address (default: `[::]:8080`) |

By default, apps load website icons from Bitwarden's icon server. It receives the website's hostname and the device's IP address, and no account data. Local names, such as `router.lan`, and names under the vault's own domain are not sent. With `NUTHATCH_ICONS=off`, every website has the same icon and nothing is sent.

All data is in two tables: `nuthatch_log` for accounts and items, `nuthatch_file` for the contents of attachments. Attachments take 1.02 times their size on disk. Back both up with `pg_dump`; the server can keep running:

```bash
docker compose exec -T postgres pg_dump -U nuthatch -Fc nuthatch > nuthatch.dump
```

To restore it:

```bash
docker compose stop nuthatch
docker compose exec -T postgres pg_restore -U nuthatch -d nuthatch --clean --if-exists < nuthatch.dump
docker compose start nuthatch
```

The connection to PostgreSQL is not encrypted, so keep the two on one host or a private network. Connect directly, not through a pooler. The server opens two connections. One server uses a database at a time. A second one waits and takes over when the first stops.

## Connecting apps

Choose **Self-hosted** on the login screen of the app and enter the server's URL. In the extension for Chrome, Edge and other Chromium browsers, choose **Log in with passkey**.

In any other app, enter your email address and choose **Log in with device**. Then approve the request on the account page at the server's URL, or in the settings of an app that is signed in, under pending requests. Both screens show the same five words; if they differ, deny the request.

In these apps, set up a PIN or biometrics next. Without one, an app signs out when it restarts and needs approval again. On Android, also change the session timeout action to **Lock**.

If the proxy asks for a client certificate, the extension does not reach the server until the browser knows which one to send, and shows no error. Set Chrome's `AutoSelectCertificateForUrls` policy, or open the server's URL in a tab and choose the certificate there. The Linux desktop app sends the first one that fits from the user's certificate store. The Android app has a setting for it, which is not tested.

| App | Status |
|---|---|
| Chromium extension 2026.10.1 and 2026.10.2 | Tested on every change |
| Chromium extension 2026.11.2 | The same tests pass |
| Linux desktop app 2026.10.1 and 2026.10.4 | Tested on every change |
| Android 2026.12.0 (F-Droid build) | Tested by hand in an emulator |
| iOS 2026.12.0 | Not run. The app's code for reading responses accepts every response of this server |
| Firefox and Safari extensions, macOS and Windows desktop apps | Not tested |

Versions before 2026.10.1 are not supported.

## Features

All item types, folders, attachments, archive, trash, import and export work. An attachment can have up to 100 MB. Changes show at once in open browser extensions and desktop apps. Phone apps show them at their next sync, because this server does not use the push services of Apple and Google. Accounts have Bitwarden's premium flag, which enables one-time codes, the health report and the phishing blocker in the apps. For the report, the app sends the first five characters of each password's SHA-1 hash to Have I Been Pwned. For the blocker, the extension downloads a list of phishing sites from Bitwarden and compares addresses on the device.

Exports ask for a verification code. The apps say it was emailed; the account page shows it instead. Items are deleted after 30 days in the trash.

Organizations, Send, emergency access, single sign-on and the command-line app are not supported. The vault key cannot be changed yet. Send is hidden in the extension and desktop app. PIN unlock is hidden in the Chromium extension, where a passkey signs in again.

## Verification

Verus proves the following about the code in [`crates/core`](crates/core/src):

- Responses to a user depend only on that user's own requests.
- A session starts only with a valid passkey, a device's refresh secret, or a request approved by one of the user's signed-in devices. Each passkey response and each approval is accepted once.
- Changing passkeys or vault keys, or deleting the account, requires a passkey used in the last two minutes. The last passkey cannot be removed.
- Removing a passkey ends all earlier sessions. Signing out a device ends its session at once.
- When two devices edit the same version of an item, the second edit is refused.
- An invitation creates one account.
- Reading the log restores the state that was written, except for sign-in requests that were still pending.

The proofs assume that Verus, the Rust compiler, Rust's standard library and the cryptography in [AWS-LC](https://github.com/aws/aws-lc) are correct. They do not cover PostgreSQL, the code around the core (HTTP, parsing of passkey responses, database access, the account page) or the apps. A compromised server could still withhold data, serve an old copy, or change the account page.

To check the proofs, put Verus `0.2026.12.06.d8ac11a` on your `PATH` and run `scripts/check.sh`. It also removes one rule at a time and confirms that a proof then fails.

## Performance

The image is a 4 MB download. The server runs one thread and holds the vaults in memory: 6 MB in all when empty, 11 MB with 500 items. PostgreSQL has a change on disk before the app is told it is saved.

The table shows CPU time per request on a shared 2-core virtual machine, without PostgreSQL's own. The baseline makes the same system calls and commits, and does nothing else.

| Request | Nuthatch | Baseline |
|---|---|---|
| Revision date | 9 µs | 6 µs |
| Change an item | 43 µs | 32 µs |
| Change an item, 64 clients at once | 12 µs | 8 µs |
| Full sync of 500 items (580 KB) | 250 µs | 110 µs |

One change is saved in 0.16 ms, against 0.15 ms for the baseline.

`cargo bench --target x86_64-unknown-linux-musl` runs these measurements, with `DATABASE_URL` set.

## Name

The red-breasted nuthatch, *Sitta canadensis*, stores seeds under bark and puts resin around the entrance of its nest to keep other animals out.

## Contributing

See [AGENTS.md](AGENTS.md) for the rules every change follows.

Not affiliated with Bitwarden, Inc. MIT licensed. The account page includes [Bitwarden's SDK](https://github.com/bitwarden/sdk-internal), which is GPL-3.0.
