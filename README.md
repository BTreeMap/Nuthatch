<img src="frontend/public/favicon.svg" width="72" alt="">

# Nuthatch

An unofficial, self-hosted server for the Bitwarden apps. You sign in with a passkey, and there is no master password.

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screens-dark.webp">
  <img src="docs/screens-light.webp" width="820" alt="Two screens of the account page: a vault with favorites and all items, and one item with its password hidden, its one-time code and its notes">
</picture>
</p>

Your passwords stay in the Bitwarden apps you may already use, and the apps talk to your own server instead of Bitwarden's. They encrypt your vault before they send it, so the server never sees what is inside. What the server does decide, such as who may sign in and which device may join, is [checked by proof](#what-is-proved). Nuthatch is made for one person or a small group.

## Features

- Use the official apps as they are, with autofill, every item type, folders, import and export.
- Sign in with a passkey. To let in a new device, approve it from one you already use.
- See a change at once in the browser extension and the desktop app, and on phones if you set up push.
- Look something up in any browser when no app is at hand. This page can only read.
- Save your vault as an encrypted file with one click. Your passkeys open it again, even if the server has lost its data.
- Store up to 5 GB of attachments, 100 MB each. One-time codes and the vault health report need no Premium plan.
- Run one 5 MB image and PostgreSQL. A fresh server uses about 6 MB of memory.

## Getting started

You need Docker, a hostname, and a reverse proxy or tunnel with HTTPS that forwards WebSockets, such as Cloudflare Tunnel, Caddy or nginx.

```bash
curl -O https://raw.githubusercontent.com/BTreeMap/Nuthatch/main/docker-compose.yml
cat > .env <<EOF
NUTHATCH_ORIGIN=https://vault.example.org
NUTHATCH_SERVER_SECRET=$(openssl rand -hex 32)
EOF
docker compose up -d
docker compose exec nuthatch /nuthatch invite joe@example.org
```

Point the proxy at `http://127.0.0.1:8080`. The last command prints a link that works for 7 days. The server does not send it, so pass it on yourself. Whoever opens it makes a passkey, and the account is ready.

- Choose the hostname once. Passkeys belong to it, so every vault stays locked if you change it.
- Add a second passkey right away, from another provider. If you lose all your passkeys, the vault cannot be recovered, not even by whoever runs the server.
- Your passkey provider must support WebAuthn PRF. iCloud Keychain, Google Password Manager and Windows Hello do, in their current versions. The page tells you if yours does not.
- Nuthatch is an early version. Make a [backup](#backups) of your vault now and then.

## Connecting apps

On the login screen, choose **Self-hosted** and enter your server's URL.

- In the extension for Chrome, Edge and other Chromium browsers, choose **Log in with passkey**.
- In any other app, enter your email address and choose **Log in with device**. Then approve the request at your server's URL, or in an app that is signed in. Both screens show the same five words. If they differ, deny it.

Set up a PIN or biometrics in these other apps next. Without one, an app signs out when it restarts and needs your approval again. On Android, also change the session timeout action to **Lock**.

Bitwarden releases a new version of its apps about once a month. Nuthatch supports the latest one and the one before it, so let the apps update themselves. Older apps are asked to update when they sign in. Update Nuthatch once a month too, because the apps only support servers that are at most two versions behind.

Every change is tested with both versions of the extension for Chromium browsers, the Linux desktop app and the Android app, and with the parts of the iPhone app that encrypt items and talk to the server.

## Without an app

Open your server's URL and sign in with your passkey. **Vault** has your passwords, notes, one-time codes and attachments, to search, copy and download. Your browser opens the items. The key is gone when you close the tab, reload it or sign out, and 15 minutes after you last used your passkey.

This page is tested with Chromium, Firefox and WebKit, the engine of Safari, on every change.

## Backups

On the same page, **Backup** saves the items of your vault as one encrypted file. The page makes a password for each file, and your passkeys find it again, so you do not have to keep it.

To restore a file, choose it under **Backup password** and copy its password. Then import the file in the Bitwarden extension as **Bitwarden (json)**, on this server or any other.

If your server has lost its data, start it empty at the same hostname. **Backup password** on the sign-in screen then opens the file with any passkey that you had when you made it. After you add a passkey, make a new backup. Without a passkey, or under another hostname, only the password opens a file. If you want to be ready for that, keep a copy of it outside the vault.

Items in the trash and attachments are not in the file. Download attachments from their items. The page tells you when you have changed the vault or added a passkey since your last backup in that browser.

If you run the server, also back up its database. It has every account and the attachments, and the server can keep running meanwhile.

```bash
docker compose exec -T postgres pg_dump -U nuthatch -Fc nuthatch > nuthatch.dump
```

The [operations guide](docs/operations.md) shows how to restore it, and covers upgrades, push to phones, website icons and every setting.

## What it doesn't do

- Organizations, Send, emergency access, single sign-on and Bitwarden's command-line app are not supported.
- You cannot change the vault key yet.
- Accounts cannot be deleted.
- Items leave the trash for good after 30 days, as with Bitwarden.

## What is proved

The part of the server that decides who may sign in, which device may join and which of two edits wins is checked with [Verus](https://github.com/verus-lang/verus). Verus proves statements about the code that runs, for every input. Among them:

- What a user gets back depends only on that user's own requests.
- A session starts only with a valid passkey, a device's own secret, or an approval from one of the user's signed-in devices. Each passkey answer and each approval works once.
- Only the account page can add or remove a passkey, within two minutes of using one. The last passkey cannot be removed.
- A removed passkey no longer signs in. If you sign a device out, its session ends at once.
- An app that renews its session is told that it is over only if a signed-in user ended exactly that session. Apps delete their vault when they hear this, so their copies survive if the server loses its data.
- When two devices edit the same version of an item, the second edit is refused, so nothing is overwritten unseen.
- An edit that arrives twice, because the app did not hear the first answer, is made once.
- An account read from the database is the one that was saved. If a row in between is missing, or a row was changed or belongs to someone else, the server refuses it.
- An app is told that a change is saved only after the database has stored it, even if the connection to the database is lost at that moment.

The proofs rely on Verus, the Rust compiler and standard library, [AWS-LC](https://github.com/aws/aws-lc) and [BLAKE3](https://github.com/BLAKE3-team/BLAKE3). They do not cover PostgreSQL, the code around this core, the account page or the apps. Someone who takes over the server could still withhold data, serve an old copy, or change the account page and so read a vault that is opened there.

`scripts/check.sh` checks the proofs. It also takes out one rule at a time and confirms that a proof then fails.

## Contributing

[AGENTS.md](AGENTS.md) has the build commands and the rules every change follows.

The red-breasted nuthatch, *Sitta canadensis*, stores seeds under bark and puts resin around the entrance of its nest to keep other animals out.

Not affiliated with Bitwarden, Inc. MIT licensed. The account page includes [Bitwarden's SDK](https://github.com/bitwarden/sdk-internal), which is GPL-3.0.
