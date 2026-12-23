# Nuthatch

Nuthatch is an unofficial, self-hosted Bitwarden server. It uses passkeys instead of a master password, and its core is verified with [Verus](https://github.com/verus-lang/verus).

Bitwarden apps encrypt a vault before they send it, so the server stores ciphertext. The server still decides who can sign in, which devices can join, and which of two conflicting edits is kept. In Nuthatch a small core makes these decisions, and its properties are proved on the code that runs. The data is kept in PostgreSQL. It is meant for one person or a small group.

This is an early version. Keep a copy of your passwords elsewhere, for example a [backup](#backing-up-a-vault).

## Installation

Nuthatch needs Docker, a hostname, and a reverse proxy that terminates TLS and forwards WebSockets, such as Cloudflare Tunnel, Caddy or nginx. The server speaks plain HTTP/1.1 on port 8080. The proxy also limits how large an attachment can be: nginx refuses requests over 1 MB unless `client_max_body_size` is raised, and Cloudflare refuses those over 100 MB on its free plan.

```bash
export NUTHATCH_ORIGIN=https://vault.example.org
export NUTHATCH_SERVER_SECRET=$(openssl rand -base64 33)   # keep a copy
docker compose up -d --build
docker compose exec nuthatch /nuthatch invite joe@example.org
```

The last command prints a link that creates an account for that email address and works for 7 days. The server does not send it, so pass it on yourself. Whoever opens it creates a passkey, and the account is ready. The passkey provider must support the WebAuthn PRF extension, and the page says so if it does not. Add a second passkey from another provider right away: if you lose all your passkeys, nobody can open the vault again.

Passkeys are bound to the hostname, so it cannot be changed later.

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL 18 or later, as `postgres://user:password@host:5432/database` |
| `NUTHATCH_ORIGIN` | The public URL |
| `NUTHATCH_SERVER_SECRET` | At least 32 characters. The server signs sessions and invitations with it. If you change it, open invitations stop working and apps may have to sign in again. Stored data does not depend on it |
| `NUTHATCH_ICONS` | Optional. Where apps get website icons (default: `https://icons.bitwarden.net`), or `off` |
| `NUTHATCH_PUSH_ID`, `NUTHATCH_PUSH_KEY` | Optional. Installation ID and key from [bitwarden.com/host](https://bitwarden.com/host), for push to phones |
| `NUTHATCH_MEMORY` | Optional. Megabytes of memory the server may use (default: 2048, minimum: 192). It takes only what it needs |
| `NUTHATCH_LISTEN` | Optional. Listen address (default: `[::]:8080`) |

### Website icons

Apps load website icons from Bitwarden's icon server unless you turn this off. That server learns the hostname of the website and the IP address of the device, and gets no account data. Local names such as `router.lan`, and names under the vault's own domain, are not sent to it. With `NUTHATCH_ICONS=off`, nothing is sent and every website has the same icon.

### Push to phones

Without push, a change appears on a phone at its next sync, which can take 30 minutes. Apple and Google deliver notifications to Bitwarden's apps only from Bitwarden, so Nuthatch passes them through Bitwarden's push relay, as Bitwarden's own self-hosted server does. Request an installation ID and key at [bitwarden.com/host](https://bitwarden.com/host), set the two variables and restart the server. Its log then says whether Bitwarden accepted them.

The relay learns that something changed, when, and the random IDs of the user, the item and the device. It also gets the address that Apple or Google assigned to the phone. It gets no names, email addresses or vault contents. If the relay is unavailable, everything except push keeps working. Push works only with the apps from the App Store and Google Play. For an installation ID from the EU region, also set `NUTHATCH_PUSH_RELAY=https://api.bitwarden.eu` and `NUTHATCH_PUSH_IDENTITY=https://identity.bitwarden.eu`.

This was tested against a stand-in for the relay, not yet with Bitwarden's relay and a phone.

### Database and backup

All data is in three tables: `nuthatch_log` for accounts and items, `nuthatch_address` for the email address of each account, and `nuthatch_file` for the contents of attachments. An attachment takes 1.02 times its size on disk. Back up all three with `pg_dump`; the server can keep running:

```bash
docker compose exec -T postgres pg_dump -U nuthatch -Fc nuthatch > nuthatch.dump
```

To restore it:

```bash
docker compose stop nuthatch
docker compose exec -T postgres pg_restore -U nuthatch -d nuthatch --clean --if-exists < nuthatch.dump
docker compose start nuthatch
```

The server opens three connections to PostgreSQL. They are not encrypted, so keep both programs on one host or a private network, and connect directly, not through a pooler. Only one server uses a database at a time. If you start a second one, it waits and takes over when the first stops.

If PostgreSQL restarts, the server connects again by itself. Requests wait for that, and after about 10 seconds they fail with a message that says so. If a change cannot be saved, the app gets an error and the change is undone. If the data of an account is damaged, the server says so in its log and refuses that account only.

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
| Android 2026.12.0 (F-Droid build) | Tested by hand in an emulator, without push |
| iOS 2026.12.0 | Not run. The app's code for reading responses and for sending attachments was compiled on Linux and works with this server |
| Firefox and Safari extensions, macOS and Windows desktop apps | Not tested |

Versions before 2026.10.1 are not supported.

## Without an app

If no Bitwarden app is at hand, or an app has become too new for your server, open the server's URL and sign in with your passkey. **Vault** shows everything you saved: passwords, notes, custom fields, one-time codes, old passwords and attachments. You can search, copy and download, and you cannot change anything there.

Your browser opens the items, so the server sees none of their contents. The key is gone as soon as you close the tab, reload it or sign out. A passkey that is saved in an item works only in an app. If the page cannot read an item, it lists the item and says so.

This is tested with Chromium on every change, on a vault filled by the official extension. In WebKit, the engine of Safari, it was tried with a stand-in for the passkey, and not yet on an iPhone.

## Backing up a vault

On the same page, **Backup** saves your vault as a file, encrypted with a password that you choose. You need no app for it. The file is Bitwarden's own password-protected export: to restore it, import it in the Bitwarden extension as **Bitwarden (json)**, on this server or any other. Keep the password outside the vault, because nobody can open the file without it.

Items in the trash and attachments are not in the file. Download attachments from their items. If an item cannot be read in full, the page names it. It also tells you if the vault has changed since the last backup you made in that browser.

On every change, a backup is compared with the extension's own export of the same vault, and imported into the extension.

## Features

All item types, folders, attachments, archive, trash, import and export work. An attachment can have up to 100 MB, and all attachments of an account together up to 5 GB, as with Bitwarden Premium. Without them, a vault can have up to 256 MB, which is more than 100,000 logins. If `NUTHATCH_MEMORY` is below 2048, the largest vault is an eighth of it. Changes appear at once in open browser extensions and desktop apps, and on phones if push is set up. Accounts have Bitwarden's premium flag, which enables one-time codes, the health report and the phishing blocker in the apps. For the report, the app sends the first five characters of each password's SHA-1 hash to Have I Been Pwned. For the blocker, the extension downloads a list of phishing sites from Bitwarden and compares addresses on the device.

When you export a vault in an app, the app asks for a verification code and says it was emailed. The account page shows the code instead. The server deletes items after 30 days in the trash.

Organizations, Send, emergency access, single sign-on and the command-line app are not supported. The vault key cannot be changed yet. Send is hidden in the extension and desktop app. PIN unlock is hidden in the Chromium extension, where a passkey signs in again.

## Verification

Verus proves the following about the code in [`crates/core`](crates/core/src):

- Responses to a user depend only on that user's own requests.
- A session starts only with a valid passkey, a device's refresh secret, or a request approved by one of the user's signed-in devices. Each passkey response and each approval is accepted once.
- Changing passkeys or vault keys, or deleting the account, requires a passkey used in the last two minutes. The last passkey cannot be removed.
- Removing a passkey ends all earlier sessions. Signing out a device ends its session at once.
- When two devices edit the same version of an item, the second edit is refused.
- An invitation creates one account.
- Reading an account from the database gives the account that was saved, also after the server has combined its older changes. The server refuses it if a row in between is missing, or if a row was changed or belongs to another account.

The proofs assume that Verus, the Rust compiler, Rust's standard library, [AWS-LC](https://github.com/aws/aws-lc) and [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) are correct. They do not cover PostgreSQL, the code around the core (HTTP, parsing of passkey responses, database access, the account page) or the apps. A compromised server could still withhold data, serve an old copy, or change the account page.

To check the proofs, put Verus `0.2026.12.06.d8ac11a` on your `PATH` and run `scripts/check.sh`. It also removes one rule at a time and confirms that a proof then fails.

## Performance

The image is a 5 MB download. PostgreSQL has a change on disk before the app is told it is saved.

One thread serves all requests. Another reads an account from PostgreSQL when it is first needed, which takes about 1 ms for 500 items, and then the account stays in memory. The server takes 6 MB when it starts, and about 100 MB with 100 accounts of 1,000 items each. When it reaches its limit, the accounts that were not used for the longest time leave memory. If that is not enough, requests wait or are refused. Attachments stay in the database and pass through in small pieces.

The table shows CPU time per request on a shared 2-core virtual machine, without PostgreSQL's own. The baseline makes the same system calls and commits, and does nothing else.

| Request | Nuthatch | Baseline |
|---|---|---|
| Revision date | 7 µs | 4 µs |
| Change an item | 35 µs | 26 µs |
| Change an item, 64 clients at once | 10 µs | 5 µs |
| Full sync of 500 items (580 KB) | 214 µs | 103 µs |

One change is saved in 0.14 ms, and in 0.12 ms by the baseline. On the same machine, without a network in between, a 105 MB attachment is saved in 0.5 s and fetched in 0.3 s.

`cargo bench --target x86_64-unknown-linux-musl` runs these measurements, with `DATABASE_URL` set.

## Name

The red-breasted nuthatch, *Sitta canadensis*, stores seeds under bark and puts resin around the entrance of its nest to keep other animals out.

## Contributing

See [AGENTS.md](AGENTS.md) for the rules every change follows.

Not affiliated with Bitwarden, Inc. MIT licensed. The account page includes [Bitwarden's SDK](https://github.com/bitwarden/sdk-internal), which is GPL-3.0.
