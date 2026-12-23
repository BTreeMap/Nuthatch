# Running Nuthatch

The proxy, backups, push, icons and settings, for whoever keeps a Nuthatch server going. The [README](../README.md) covers the first start and how to connect apps.

## The proxy

Nuthatch speaks plain HTTP/1.1 on port 8080. The proxy in front of it handles HTTPS and must forward WebSockets.

The proxy also limits how large an attachment can be. nginx refuses requests over 1 MB until you raise `client_max_body_size`. Cloudflare's free plan refuses them over 100 MB.

If the proxy asks for a client certificate, tell the browser which one to send. Otherwise the extension cannot reach the server and shows no error. Set Chrome's `AutoSelectCertificateForUrls` policy, or open the server's URL in a tab and choose the certificate there. The Linux desktop app sends the first one that fits from your certificate store. The Android app has a setting for it, which has not been tested here.

## Backups and upgrades

Everything is in the PostgreSQL database, attachments included. An attachment takes 1.02 times its size on disk. Back the database up while the server runs:

```bash
docker compose exec -T postgres pg_dump -U nuthatch -Fc nuthatch > nuthatch.dump
```

To restore it:

```bash
docker compose stop nuthatch
docker compose exec -T postgres pg_restore -U nuthatch -d nuthatch --clean --if-exists < nuthatch.dump
docker compose start nuthatch
```

To upgrade, run `docker compose pull nuthatch` and `docker compose up -d`.

## Push to phones

Without push, a phone shows a change at its next sync, which can take 30 minutes.

Apple and Google deliver notifications to Bitwarden's apps only from Bitwarden. So Nuthatch sends them through Bitwarden's push relay, as Bitwarden's own self-hosted server does. Ask for an installation ID and key at [bitwarden.com/host](https://bitwarden.com/host), put them into `.env` and run `docker compose up -d` again. The log then says if Bitwarden accepted them.

```bash
NUTHATCH_PUSH_ID=<installation ID>
NUTHATCH_PUSH_KEY=<installation key>
```

For an ID from the EU region, also set `NUTHATCH_PUSH_RELAY=https://api.bitwarden.eu` and `NUTHATCH_PUSH_IDENTITY=https://identity.bitwarden.eu`.

The relay learns that something changed and when, the random IDs of the user, the item and the device, and the address that Apple or Google gave to the phone. It gets no names, email addresses or vault contents. If the relay is down, everything but push keeps working. Push needs the apps from the App Store or Google Play.

This was tested against a stand-in for the relay, and not yet with Bitwarden's relay and a phone.

## Website icons

Apps load the icons of websites from Bitwarden's icon server. It learns the name of the website and the IP address of the device, and nothing about the account. Local names such as `router.lan`, and names under your vault's own domain, are never sent there. With `NUTHATCH_ICONS=off` nothing is sent, and every website has the same icon.

The health report and the phishing blocker of the apps also use other services. For the report, the app sends the first five characters of each password's SHA-1 hash to Have I Been Pwned. For the blocker, the extension downloads a list from Bitwarden and compares addresses on the device.

## Codes for exports

When you export a vault in an app, the app asks for a code and says it was emailed. Nuthatch sends no email. The code is on the account page, under Code for exports. The Backup on that page needs no code.

## The database

Nuthatch needs PostgreSQL 18 or later. It opens three connections, which are not encrypted, so keep both on one host or a private network. Connect directly and not through a pooler.

One server at a time uses a database. A second one waits, and takes over when the first one stops.

When PostgreSQL restarts, Nuthatch connects again by itself. Requests wait, and after about 10 seconds they fail with a message that says so. If a change cannot be saved, the app gets an error and the change is undone. If the data of one account is damaged, the server says so in its log and refuses that account only.

## Memory and speed

A fresh server uses 6 MB. With 100 accounts of 1,000 items each in memory, it uses about 100 MB. An account is read from PostgreSQL when it is first needed, which takes about 1 ms for 500 items, and then stays in memory. At the limit, `NUTHATCH_MEMORY`, the accounts that were not used for the longest time make room.

A vault can have up to 256 MB without attachments, which is more than 100,000 logins. With a limit below 2048 MB, the largest vault is an eighth of it.

The table shows processor time per request on a shared virtual machine with 2 cores, without PostgreSQL's own. The baseline makes the same system calls and commits, and does nothing else.

| Request | Nuthatch | Baseline |
|---|---|---|
| Ask if anything changed | 7 µs | 4 µs |
| Change an item | 35 µs | 26 µs |
| Change an item, 64 clients at once | 10 µs | 5 µs |
| Load a whole vault of 500 items (580 KB) | 214 µs | 103 µs |

A change is on disk after 0.14 ms, and only then does the app hear that it is saved. On the same machine, with no network in between, a 105 MB attachment is saved in 0.5 s and fetched in 0.3 s. `cargo bench --target x86_64-unknown-linux-musl` measures all of this, with `DATABASE_URL` set.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | PostgreSQL 18 or later, as `postgres://user:password@host:5432/database` |
| `NUTHATCH_ORIGIN` | required | The public URL. Permanent, because passkeys belong to its hostname |
| `NUTHATCH_SERVER_SECRET` | required | At least 32 characters. Signs sessions and invitations. With another one, open invitations stop working and apps may have to sign in again. No data depends on it |
| `NUTHATCH_ICONS` | `https://icons.bitwarden.net` | Where apps get website icons, or `off` |
| `NUTHATCH_PUSH_ID`, `NUTHATCH_PUSH_KEY` | none | Installation ID and key for push |
| `NUTHATCH_PUSH_RELAY` | `https://push.bitwarden.com` | The push relay |
| `NUTHATCH_PUSH_IDENTITY` | `https://identity.bitwarden.com` | Where Nuthatch signs in to the relay |
| `NUTHATCH_MEMORY` | `2048` | Megabytes of memory the server may use, at least 192. It takes only what it needs |
| `NUTHATCH_LISTEN` | `[::]:8080` | Where Nuthatch listens |
