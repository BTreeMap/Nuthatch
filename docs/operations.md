# Nuthatch operations

Nuthatch is a single process with one HTTP listener (port 8080) on top of a PostgreSQL database. It implements the part of Bitwarden's server interface that the official apps need for personal vaults. The apps encrypt a vault before they send it, so the server stores only ciphertext. It decides who may sign in, which device may join and which of two conflicting edits is kept.

This document covers deployment, the database, recovery, connections to other services, and configuration. The [README](../README.md) covers the first start, the supported apps, and what is proved about the server.

## Deployment model

The server speaks HTTP/1.1 without TLS. The reverse proxy or tunnel in front of it terminates TLS and must forward WebSockets, through which the browser extension and the desktop app learn of changes. The compose file publishes the port on `127.0.0.1` only, for a proxy on the same host.

The proxy should offer HTTP/2 to the apps, as Cloudflare and Caddy do by default and nginx does with `http2 on`. A router that restarts forgets its connections, and a device that is wired to a switch may not notice. In our test the extension was up to date again after 13 seconds over HTTP/2, and after 16 minutes over HTTP/1.1. It could not sync in between.

`NUTHATCH_ORIGIN` is permanent. Its hostname is the WebAuthn relying party ID to which every passkey is bound, so under another hostname no passkey opens its vault.

The proxy must accept request bodies as large as the attachments that users store, which Nuthatch limits to 100 MiB. nginx refuses bodies over 1 MB unless `client_max_body_size` is raised, and Cloudflare's free plan refuses those over 100 MB.

The proxy must not answer 401 or 403 itself. An app takes either one as the end of its session, signs out and deletes its copy of the vault. A rule that blocks requests, for example those without a client certificate, should close the connection or answer with another status.

A proxy can also ask for a client certificate, if each app is able to send one:

- The extension cannot reach the server, and shows no error, until the browser knows which certificate to use. Set Chrome's `AutoSelectCertificateForUrls` policy, or open the server's URL in a tab and choose the certificate there.
- The Linux desktop app sends the first certificate in the user's store that fits.
- The Android app has a setting for a certificate.

The image contains one static binary, and runs as uid 65532 with a read-only root filesystem and no capabilities. It is built for `linux/amd64` and `linux/arm64`.

## Accounts

An account is created with an invitation link:

```bash
docker compose exec nuthatch /nuthatch invite joe@example.org       # valid for 7 days
docker compose exec nuthatch /nuthatch invite joe@example.org 2     # valid for 2 days
```

The link is signed and creates one account. The server does not store it, so an unused link cannot be withdrawn before it expires, except by replacing `NUTHATCH_SERVER_SECRET`. An account whose passkeys are all lost cannot be recovered, because the server never holds a key that opens a vault.

Accounts cannot be deleted, and each email address has one account. A person who lost every passkey can be invited again under another address, such as `joe+2@example.org`.

An app stays signed in until its device is signed out on the account page. From then on the server refuses it. The browser extension and the desktop app delete their vault at once if they are connected. Any app does so when it renews its session, within an hour of its next use.

The account page is not a device: its session ends 15 minutes after the last use of a passkey, and the server stores nothing about it. Removing a passkey prevents new sign-ins with it and leaves devices signed in.

## Storage

Nuthatch needs PostgreSQL 18 or later and opens three connections. They are not encrypted, so keep both programs on one host or on a private network.

An advisory lock, held for the duration of a connection, ensures that one server at a time uses a database. A second server waits for the lock, and takes over when the first one stops. The lock does not work through a connection pooler, so Nuthatch has to connect to PostgreSQL directly.

Nuthatch supports only Bitwarden's account encryption version 2. Each vault item is stored as a single encrypted blob.

A change is committed to disk before the app is told that it is saved. Failures are handled as follows:

| Failure | Behavior |
|---|---|
| PostgreSQL restarts or the connection breaks | The server reconnects. Requests wait for up to about 10 seconds and then fail with 503 |
| A change cannot be saved | The app gets an error and the change is undone |
| The database is lost, or older than the sign-in of an app | The app gets 503. It keeps its copy of the vault, and cannot sync |
| An app does not receive the answer to a change | Browsers send the same request again. The server makes the change once and answers as before |
| The connection to an app breaks | The extension connects again after 2 to 5 minutes, or at once when someone returns to a computer that was unused for 5 minutes. Until then it can show an old copy of an item, and an edit of that copy is refused |
| Rows of an account are damaged | The server logs it and refuses that account. Other accounts are not affected |

## Backup and recovery

The database holds all state, including attachments, each of which takes 1.02 times its size. The dump can run while Nuthatch serves requests:

```bash
docker compose exec -T postgres pg_dump -U nuthatch -Fc nuthatch > nuthatch.dump
```

To restore it:

```bash
docker compose stop nuthatch
docker compose exec -T postgres pg_restore -U nuthatch -d nuthatch --clean --if-exists < nuthatch.dump
docker compose start nuthatch
```

The server tells an app to delete its vault only if the database has a record that its session was ended. Neither a restore nor an empty database does that. After a restore:

- A device that signed in after the backup is unknown to the server. It keeps its vault but cannot sync. Copy what is only there, then sign out in the app and sign in again.
- A device that was signed out after the backup is signed in again. Sign it out once more.
- Any other device can replace its copy with the restored vault as soon as it connects. If it has newer items, take it offline and copy them first.

No stored data depends on `NUTHATCH_SERVER_SECRET`. With another secret, open invitations stop working. An app cannot sync until it renews its session, which it does within an hour.

### Backups made by users

On the account page, a user can save the items of a vault in Bitwarden's [password-protected export format](https://bitwarden.com/help/encrypted-export), which the Bitwarden apps import. The browser encrypts the file and derives its password. The server stores neither, and which passkeys can open a file depends on whether it still has its data:

| Server | Passkeys that open a file |
|---|---|
| Has its data | Every passkey of the account, including those added after the file was made |
| Has lost its data | The passkeys that the account had when the file was made |

In the second case, start an empty server with the same `NUTHATCH_ORIGIN`, whose hostname the passkeys are bound to. **Backup password** on its sign-in screen opens the file with a passkey and sends nothing to the server. Then invite the user again. The new account imports the file with that password.

### Keys of a backup

The password of a file is derived from the file's own key, and this key from the account key. The browser makes the account key when the account is created, and it never changes. It does not depend on Bitwarden's keys, so a change of the vault key does not affect old files.

```text
child(key, name, data) = HKDF-SHA-512(key, info: name || 0x00 || data), without salt, 64 bytes
wrap(key, secret)      = "1." || base64(AES key wrap of secret, with the first 32 bytes of key)

account key  = child(64 random bytes || PRF output of the first passkey, "nuthatch account v1")
unlock key   = child(PRF output, "nuthatch unlock v1")
slot key     = child(PRF output, "nuthatch slots v1")

The server stores two wrapped keys with each passkey:
  wrap(unlock key, account key)
  wrap(child(account key, "slots v1", credential ID), slot key)

A file has a member "nuthatch" next to those of Bitwarden's format:
  "random"     first 32 bytes of child(account key, "random v1",
               32 random bytes || SHA-512(content)), in base64
  "backup v1"  a slot for each passkey, by its credential ID in base64url:
               wrap(child(slot key, "backup v1"), file key)

file key  = child(account key, "backup v1", random)
salt      = first 16 bytes of child(file key, "salt", random || SHA-512(content))
password  = child(file key, "password", salt), where each byte modulo 32 selects
            one character of 23456789abcdefghijkmnpqrstuvwxyz
```

HKDF is defined in RFC 5869 and AES key wrap in RFC 3394. The PRF output is the 32 bytes that WebAuthn's PRF extension returns for the input SHA-256("passwordless-login"), the same input that the Bitwarden apps use. The content is the export before encryption, in UTF-8. The member `salt` of the file is the salt in base64.

- The server cannot open either wrapped key, because each requires the PRF output of a passkey.
- The account key opens the slot keys, and a slot key opens neither the account key nor an unlock key. No key is wrapped with a key that it opens.
- A slot holds the key of its file only, which leads neither to another file nor to the account key.
- Files with different contents have different keys, even if the browser's random source is broken.
- A removed passkey no longer signs in. It still opens the files that have a slot for it, and no later file. Together with a copy of the database that still has its wrapped keys, such as one from before the removal, it opens every file and the vault in that copy.
- Someone who was given the password of a file can encrypt other contents with it. The page compares the salt with the contents and refuses such a file. An app does not notice.
- Someone who has a passkey with a slot in a file, even a removed one, can replace the contents, and the page accepts the file.
- A file shows the number of passkeys and their credential IDs.

## Upgrades

Upgrade once a month. Apps update by themselves, and Bitwarden makes them for servers that are at most [two monthly versions](https://contributing.bitwarden.com/contributing/version-compatibility/) behind.

Take a backup first. `docker compose pull` and `docker compose up -d` then install the newest version of the main branch. To follow releases, or to stay on one version, set `NUTHATCH_IMAGE_TAG` in `.env`:

| Tag | Image |
|---|---|
| `latest` | The newest version of the main branch (default) |
| `stable` | The highest release |
| `0.1` | The highest release of the 0.1 series |
| `0.1.0` | The newest release numbered 0.1.0 |
| `0.1.0-20261226-1a2b3c4` | Exactly this version |

The [releases page](https://github.com/BTreeMap/Nuthatch/releases) lists every version. `docker compose exec nuthatch /nuthatch --version` prints the one in use.

## Push to phones

Without push, a phone shows a change at its next sync, which can take 30 minutes.

Apple and Google deliver notifications to Bitwarden's apps only from Bitwarden, so Nuthatch sends them through Bitwarden's push relay, as Bitwarden's own self-hosted server does. Request an installation ID and key at [bitwarden.com/host](https://bitwarden.com/host), add them to `.env`, and run `docker compose up -d`. The log then states whether Bitwarden accepted them.

```bash
NUTHATCH_PUSH_ID=<installation ID>
NUTHATCH_PUSH_KEY=<installation key>
```

For an ID from the EU region, also set `NUTHATCH_PUSH_RELAY=https://api.bitwarden.eu` and `NUTHATCH_PUSH_IDENTITY=https://identity.bitwarden.eu`.

The relay learns the time and kind of a change, the IDs of the user, the item and the device, the address that Apple or Google assigned to the phone, and when the phone signed in. It learns no names, email addresses or vault contents. If the relay is unavailable, only push stops working. The server repeats a failed call later, and a failure for one phone delays the others by 10 seconds at most. Push requires the apps from the App Store or Google Play.

Every change is tested against a stand-in for the relay. Registering a phone, sending to it and signing it out were also tested with Bitwarden's relay, up to its answer.

## Other services that apps contact

| Purpose | Service | What it learns |
|---|---|---|
| Website icons | Bitwarden's icon server, or the one in `NUTHATCH_ICONS` | The hostname of the website and the IP address of the device |
| Vault health report | Have I Been Pwned | The first five characters of each password's SHA-1 hash |
| Phishing blocker in the extension | A list published by Bitwarden | That the list was downloaded. The app compares addresses on the device |

For icons, Nuthatch redirects the app to the icon server and does not contact it itself. It never redirects for local names such as `router.lan` or for names under the vault's own domain. With `NUTHATCH_ICONS=off` it redirects for none, and every website has the same icon.

## Verification codes for exports

Before an export, an app asks for a verification code and says that it was emailed. Nuthatch sends no email and shows the code on the account page instead, under Verification code. A backup made on that page needs no code.

## Resource use

Nuthatch reads an account from PostgreSQL on first use, which takes about 1 ms for 500 items, and then keeps it in memory. It uses 6 MB without accounts, and about 100 MB with 100 accounts of 1,000 items each. When it reaches the limit set by `NUTHATCH_MEMORY`, it evicts the accounts that were unused for the longest time.

The following table compares the CPU time per request with a baseline that makes the same system calls and commits and does nothing else. We measured both on a shared virtual machine with 2 cores. PostgreSQL's own CPU time is not included.

| Request | Nuthatch | Baseline |
|---|---|---|
| Ask whether anything changed | 7 µs | 4 µs |
| Change an item | 35 µs | 26 µs |
| Change an item, 64 clients at once | 10 µs | 5 µs |
| Load a vault of 500 items (580 KB) | 214 µs | 103 µs |

On the same machine, a change is on disk after 0.14 ms. Without a network in between, an attachment of 100 MiB is saved in 0.5 s and fetched in 0.3 s. `cargo bench --target x86_64-unknown-linux-musl` repeats these measurements, with `DATABASE_URL` set.

## Limits

| Resource | Limit | Beyond it |
|---|---|---|
| Vault without attachments | 256 MiB, or an eighth of `NUTHATCH_MEMORY` if that is less | 400 |
| Attachment | 100 MiB | 400 |
| Attachments of an account | 5 GiB | 400 |
| Name of an account or a passkey | 256 bytes | 400 |
| Sign-in requests waiting for approval, per account | 16 | 429 |
| Body of a request | 100 MiB, or the limit of a vault if that is less | 413 |
| Body of a request without a valid access token | 64 KiB | 503 |
| Request line and headers | 16 KiB, 64 headers | 431, and the connection closes |
| Time for a passkey prompt | 5 minutes in the browser, 10 minutes on the server | 400 |
| Session on the account page | 15 minutes after a passkey was used | 401 |

256 MiB hold more than 100,000 logins. The account page allows 64 UTF-16 units for the name of a passkey, which always fit in 256 bytes.

## Configuration

The compose file sets `DATABASE_URL` and passes every other variable in `.env` to Nuthatch. `docker compose up -d` applies a change.

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | PostgreSQL 18 or later, as `postgres://user:password@host:5432/database` |
| `NUTHATCH_ORIGIN` | required | Public URL. Its hostname is the WebAuthn relying party ID. Permanent |
| `NUTHATCH_SERVER_SECRET` | required | At least 32 characters. Key for sessions and invitations |
| `NUTHATCH_ICONS` | `https://icons.bitwarden.net` | Icon server to which apps are redirected, or `off` |
| `NUTHATCH_PUSH_ID`, `NUTHATCH_PUSH_KEY` | none | Installation ID and key for push |
| `NUTHATCH_PUSH_RELAY` | `https://push.bitwarden.com` | Push relay |
| `NUTHATCH_PUSH_IDENTITY` | `https://identity.bitwarden.com` | Where Nuthatch obtains its token for the relay |
| `NUTHATCH_MEMORY` | `2048` | Upper limit for memory in MiB, at least 192. Nuthatch allocates only what it needs |
| `NUTHATCH_LISTEN` | `[::]:8080` | Listen address. `[::]` is every interface, over IPv4 and IPv6 |
