# AGENTS.md

Nuthatch = self-hosted Bitwarden server. Passkey only, personal vaults only. Rust core verified in Verus. Goal: rules that guard vault proved on code that runs.

State: server, page (account, read-only vault) work. Tests run official Chromium extension and Linux desktop app. Tried by hand: Android. Not built: vault key rotation on page (core has it, proved; must send new key and name of every attachment entry too). Not tried: iOS, Firefox, Safari, desktop on macOS and Windows.

## Writing

- README = front page for users and operators, short humanized prose: one sentence that defines app, pictures, first start, features, then what user cannot undo and limits. No implementation detail. This file: what next code change needs, caveman.
- `docs/` = for experienced operator or engineer, register of systems paper: exact terms, each mechanism with its cost and consequence, each number with its conditions, sentences that connect cause and effect. No hype, no history. Same section names in all four apps, in this order, where app has subject: Deployment model, Authentication, Authorization, Storage, Backup and recovery, Upgrades, Limits, Configuration.
- File names in `docs/` = one vocabulary for Lynx, Serval, Eider and Nuthatch. Lower case, hyphens, noun for subject, then variant: `operations.md` (deploy, access, recovery, configuration), `api.md` (endpoints), `performance.md` (design for speed), `measurement.md` (method), `benchmarks/<date>-<subject>.md` (one record), `screens-light.webp`, `screens-dark.webp` (README pictures). Title = app, then subject. New purpose = one new noun of same kind, added here in all four. Capitals only for names that tools look for: `README.md`, `AGENTS.md`, `LICENSE`.
- README pictures = two phone screens (390x660 at 2x) side by side, rounded, transparent around, WebP quality 80. Example data only, and names from outside services in their real shape. Shown screen changes = both pictures change, same PR.
- Text on screen, in CLI, log and errors = least that works. Three jobs only: name a thing, say what a choice costs before it is made, say how to recover from failure. None of them, or screen already says it = delete. Standard term; no hype, no homely words ("bound to its hostname", not "belongs to it forever"). Heading, label = noun. Button = verb. Labels of one set = one shape. Full sentence only for note, question, log line, server's error. Error on screen = cause alone, phrase of 24 characters: one line on phone. No status code, no exception name. Place says what failed, button says what to do next. One name per thing. Placeholder = name of value, never question or advice. Server "responds" and "returns"; whoever runs it = "server administrator". No dash, no "(s)", no "optional".
- Comment = reason code cannot show: outside behavior, order, hazard, stored format, unit, measured cost. Every reader pays for it, and it goes stale unseen: try better name first. Caveman, one line, about ten words. Never restates name, type or next line. No banners. Same for doc comments, unless tool prints them (clap help).
- Docs and comments state current truth only. No history: no "was", "previously", "no longer", no decision dates, no story of how code got here. Git keeps history.
- Line stays only while next change needs it. Settled or stale = delete. Change = edit line in place, never append correction.
- Setup = `docker-compose.yml` and `.env`, same shape in Lynx, Serval, Eider and Nuthatch. Compose file needs no edit for a setting: it sets `DATABASE_URL`, stops with a reason when required variable is missing, passes all of `.env`. README shows one finished `.env`: secret, address, sign-in, each group with one line of comment above, never beside: `docker run --env-file` takes that for value. No `.env.example`: second copy goes stale.
- New or changed environment variable: update `crates/server/src/main.rs` and table in `docs/operations.md` together. Into README only if every deployment needs it.
- Names: passkey, account, vault, item, attachment, device, sign in. Refusals show inside apps: two short sentences at most.
- README and `docs/operations.md` never claim proof beyond what `scripts/check.sh` checks, nor app support beyond what ran.

## Principles

Ranked; earlier wins on conflict. Every rule below serves one.

1. Server never holds key that opens vault.
2. Stored data never breaks.
3. Only passkey, device secret or approval makes session.
4. Proof covers code that runs.
5. Official apps work unmodified.
6. Request costs little more than its system calls.
7. Least code, least trust.

## 1. Server never holds key that opens vault

- Vault items, wrapped keys, passkey key sets = opaque bytes. Server never decrypts them; reads only JSON member names of item to separate its own from app's.
- PRF output never leaves browser. `passkey.ts` builds JSON sent to server field by field. Vault key never leaves `session.ts`: screens get functions, not key.
- SDK makes account keys only through call that posts them. Page answers that call itself (`makeAccount`); only wrapped keys go on to `/api/join`.
- Page policy: `default-src 'none'`, own files only. No third-party script, font, analytics.
- Vault leaves page only as file sealed with user's password (backup), or item by item on click.
- No recovery code, no escrow, no operator bypass. Page asks for second passkey right after first.

## 2. Stored data never breaks

- PostgreSQL 18 or later, nothing else. `nuthatch_log` = users, row = `(owner, version, body)`, versions one apart. First row = whole user, each later one = changes of one save. Layout in `engine.rs`, records in `wire.rs`. SQL only in `db.rs` (saves), `reader.rs` (reads, folds), `parts.rs` (attachments).
- Rows = truth, memory = copies. User may leave memory any time between saves, comes in only through `engine::open`. Missing copy changes speed, never answer: proved for core. Rest of server = `tests/memory.rs`: same requests to two servers, one of which drops half of its users after every turn (`NUTHATCH_TEST_FORGETFUL=1`, debug build only). CI runs every server test that way too. Lists in answers have no order: page and apps sort.
- Reader reads only who is not in memory: checked right before each read, and only finished read brings users in. So nobody writes rows while they are read. Same user can be wanted under several names (`Who`).
- Never hold index over all users. Address and sign-in request lead to user through database (`Who`); indexes cover users in memory only.
- Permanent, add but never change: record tags and field order (`wire::fields`), first byte of item, `Head` and `Entry` layout, `PART`, `KNOWN` order (`vault.rs`), public key first byte (`webauthn.rs`), field names of structs kept in `info`, `profile`, `keys`, `wrapped`. Other row layout = other `FORMAT`, old one stays readable.
- Rows hold deltas, not requests: code of `decide` may change, meaning of old delta may not.
- Commit, then answer. Session sets `synchronous_commit = on` itself.
- Row is saved only behind the row its writer knows. Key `(owner, version)` alone is not enough: folding frees low versions, and writer with old copy fits in there.
- Fold = user's rows up to a saved one become one row. Made from rows alone, each checked, never from memory: else damage gets a fresh checksum. Proved: changes nothing at any time, whatever was added behind meanwhile. Takes place of newest of them, only if that still begins with same `tip`, so newest row never goes away. Old rows go by `DELETE`, never `TRUNCATE`: a dump under way must see them.
- Nothing deletes an account. `Delta::Leave` and `Delta::DropPasskey` (ends every session too) = old rows: read, never written.
- No change touches two users. Only thing they can meet in = `nuthatch_address` (email, owner), written in same statement as join.
- One save = all users with changes, one commit. Every statement says how many rows it touched: none = only that user is in doubt. PostgreSQL error = everyone in that save is.
- User in doubt leaves memory and is read again. Newest row begins with `tip` = saved, answer goes out. Anything else = answer becomes 503. Never guess, never answer first.
- Lock on whole database stays: no check at save stops second server from answering out of old copy. And lock is free again only once lost session's commit has happened or never will: so lock first, then read. Pooler breaks this: connect directly.
- Lost connection = all three closed, everyone out of memory, uploads over. Thread opens new `Store`. Requests wait in their input buffer, 503 after `PATIENCE`.
- Row changed, missing in between, or of another user = that account is shut, others go on. Nothing of it is deleted, attachments neither.
- Attachment = entry in log (`file.rs`) plus contents in `nuthatch_file` (`parts.rs`), raw bytes, one part per page, own connection. Entry says whole only after all parts are in; parts go only after log without entry is saved. So crash leaves only parts nobody names. `Loop::clear` deletes them, first time user is in memory in a session. That connection does not wait for disk: log's next commit flushes all WAL before it.
- App keeps answer to announcement (`attachment/v2`) as its copy of item. So item changes there; end of upload changes only entry. Item changed at end = app's next edit refused.
- Versions of one item never share a second, account revision rises with every change. Some apps cut revision to seconds, so core compares seconds.

## 3. Only passkey, device secret or approval makes session

- One record per device. No session table. Token = 57 fixed bytes plus 32-byte tag, third part of a JWT-shaped string; first two parts only for apps, server never reads them.
- App's token names user, device, epoch, expiry. Epoch bump clears devices and requests to join.
- Account page = no device: no record, no refresh token, no socket. Its token names time of passkey touch instead, ends 15 minutes later.
- Page or app = origin in passkey's response (`webauthn::check`): browser writes it, passkey signs it.
- No password anywhere. Approved device signs in with password grant's wire shape; its password field holds access code only.
- Adding, removing passkeys, rotation = page only, touch under two minutes old. App never can: its token travels in address of `/notifications/hub`.
- Removing passkey ends no session: user signs devices out one by one. Rotation ends all.
- Stored secrets and access codes are hashes, compared as hashes: plain `==` leaks nothing useful by time. Raw secret comparison = `Key::check`.
- Request identity comes only from `App::claims`, except link to one attachment: signed, 5 minutes, apps follow it without token. Handlers see vault only through `State::session`. Never take user id from body or path.
- Challenges and invitations = signed statements, never stored. Challenge works once: passkey remembers newest it answered. Invitation holds account id and hash of email address, address itself stands next to it in link. Used invitation = account exists; no other record.
- Requests to join are saved like all else, at most 16 per user. Id = first 8 bytes of user's id, then 8 random: leads to user without a table.

## 4. Proof covers code that runs

- `decide` reads one user and answers, `alter` is only function that changes one, for requests and for rows alike. Both proved equal to `model.rs`. No clock, randomness or I/O inside.
- `seal` and `open` proved to fit: what one says to save, other reads back as same user.
- Theorems about model in `theorems.rs`. Theorem states wanted property in own words; never reuse predicate that code checks: proves nothing.
- New rule = new theorem plus broken variant in `scripts/check.sh`.
- Prove own logic, trust std. Std has the operation = call it, never rewrite it to get a proof. `vstd` specifies it = use that. It does not = state the assumption in `stdlib.rs`: one line of std, one ordinary test.
- Trusted code only in `stdlib.rs` and `crypto.rs`; `check.sh` enforces. No `admit`.
- Trusted outside proof: `webauthn.rs`, `db.rs`, routing. Keep small; move rule into core when it guards vault.

## 5. Official apps work unmodified

- App behaviour claims need run against real app. Reading app source is not evidence: released build differs from source tree.
- `e2e` = person's main paths in official extension and desktop app, behind TLS proxy. New path = new step there. Run before claiming app works. CI runs oldest supported version and newest on GitHub. Chrome store is ahead of GitHub: before release, run store build too (`EXTENSION`). Apps reach this machine only: Bitwarden's live flags change their screens. Flake = find cause, may be server's. Never job retry or bigger sleep. Reproduce: 3 runs at once.
- Test never looks for free port by bind and close. Program that other thread starts holds copy of listener from fork to exec: connects succeed, then all reset. Server binds port 0 and prints it. Printed line = ready. Connect that succeeds = not proof.
- Hide what server lacks: apps obey policies of an accepted organization and show it nowhere (`POLICY_HOLDER`). No PIN where passkey signs in; PIN stays where sign-in needs approval. Not hidden = 400 with one sentence, app shows it. Policy or flag needs run in each app it goes to.
- Premium always on. `creationDate` stays old: young account = setup cards and extra requests.
- Android opens vault after approval only when token answer has `Key`, and as trusted device would ask for approval after every lock: it gets `KeyConnectorOption` instead. Apps differ in case of request names: Bitwarden's server ignores it.
- Android hides attachment whose `url` in item is null.
- Export in app needs code that Bitwarden emails. Page shows it. Made from time and user, never stored; guards nothing on server.
- Apps promise trash is emptied after 30 days: sync does it.
- Store item members server does not own exactly as sent, unknown kinds too. Members apps expect though absent = `KNOWN`, sent as null.
- V2 account encryption only.
- RP ID = exact hostname of `NUTHATCH_ORIGIN`: extension derives it from server URL. Permanent; changing it locks every vault.
- 403 to signed-in app signs it out. Use only on page's own calls.
- App syncs once SignalR handshake is answered. Device signing in: answer 3 seconds after its last sync. Sooner = two syncs meet, extension 2026.11 shows empty list. Later = sync takes back what user just saved. Any other device: answer at once.
- Push carries item's revision, never clock: apps skip news no newer than own copy.
- Input: take all that standard allows, and some drift: longer, padded, other case. Refuse only what no honest client sends, such as NUL, which PostgreSQL text cannot hold: 4xx, never 500, and honest requests pay nothing for check. Output: exactly as standard says.
- Length = one `len()` when value is saved, in server only. Bytes: name 256, line 1,024, note 16 KiB, link 64 KiB, text 8 MiB. Page allows a quarter in UTF-16 units (`kit/sizes.ts`) and says when text is longer, never `maxLength`: it cuts pasted text unseen. Columns = `text`, no length. What software makes (id, key, token) = its own format, no size here. Whole request = twice largest honest one, at least.

## 6. Request costs little more than its system calls

- One thread serves, one `epoll` loop (`net.rs`). Turn = read all, run all, start save, send what may leave, then close dead sockets. No locks, async runtime. Nothing blocks once serving. What takes longer as vault grows and is no answer = reader's work.
- One save at a time; changes made meanwhile share next one. Next save starts before answers of last one are sent.
- Answer waits only while its user has unsaved changes (`App::shown`): others cannot show in it, that is proved. `App::here` and `App::user` = only ways to a user; they note whom answer is about. Same for live updates.
- Request lacks something (`Need`: user, room in memory, fold): handler returns before it has done anything, loop runs request again once it is there. So: first look at user and ask for room, then act.
- Reader (`reader.rs`) = thread with own connection. One job at a time: up to 64 users, or one fold, in turn. User being read is not in memory, so nobody writes rows meanwhile.
- Changes behind first row over half a vault (`is_piled`) = user's next change waits for fold. Else fast writer outgrows what can ever be read again.
- One limit for memory (`NUTHATCH_MEMORY`); `memory.rs` says what things take. Large thing = counted before it is there: body, answer, file transfer, reader's work. No room: users go, longest unused first, but never one with unsaved change. Room = nobody goes. Still none: request waits, 503 after `PATIENCE`. New large thing = count it, then `MEMORY_SECONDS=30` with release build in `NUTHATCH`, run `tests/memory.rs`.
- All other limits follow from that one (`Limits`): vault = an eighth, 256 MB at most, by `memory::size`, which also bounds answer that shows all of it. Then whatever largest vault needs fits, one thing at a time. Other ratio = `tests/memory.rs` with `MEMORY_MB` at 192 and 2048.
- Attachments: 100 MB each (phone apps' limit, and Cloudflare's), 5 GB per account (Bitwarden Premium's). Apps cannot be told a lower number, so server refuses at announcement. Size of one file costs others nothing: pieces.
- Bound = floor: bare loop with same bytes and same commit. `cargo bench` prints both. Judge change by `over` and `ratio`, on musl target.
- Two builds: `NUTHATCH=<binary> cargo bench`, ABBA order, compare best and range.
- File goes through in chunks of 32 parts, at most two in memory per connection. Next chunk is asked for only when app took last one.
- Response body is written straight into connection's buffer, length patched after. One spare buffer kept by loop.
- Work once per item at write, not per sync: item stored as ready JSON, cipher front = template.
- Token check = one MAC, no JSON.
- Phone push = own thread (`phone.rs`), work goes over bounded channel, never waited for, dropped when full. No other threads stay; one more opens lost database session.
- Allocator = mimalloc, Microsoft's bindings, on every target. It keeps freed memory for a while: fast. Over half of limit in use = it gives back at once.

## 7. Least code, least trust

- Crypto in one module (`crypto.rs`). Hash, MAC, key derivation that only server reads = BLAKE3: tokens, challenges, invitations, links, export code, stored secrets, rows, page tags. Others fix it = theirs: SHA-256 (WebAuthn), SHA-1 (WebSocket). Signatures, randomness = AWS-LC. Exceptions: `postgres-protocol` signs in to database with its own; TLS to relay = rustls on AWS-LC, Mozilla roots, inside `ureq`.
- Purpose string of `Key::derive` = permanent and unique.
- `unsafe` forbidden in `server`, `http` and `postgres` crates.
- `crates/http`, `crates/postgres` know nothing of Nuthatch: no route, no SQL, no key. `http` = bytes in caller's buffers, no I/O. `postgres` = one socket, no thread; `Session` waits, `Nonblocking` never does. Which headers, statements and settings this server wants = `http.rs`, `store.rs`, `db.rs`, `reader.rs`, `parts.rs`.
- Incoming = plain HTTP/1.1. TLS, client certificates = proxy's work, never trust what proxy checked. Proofs hold without it.
- First check problem exists, then simplest design. Prefer deleting to adding. One implementation per concern. Abstraction only for second real use.
- Files small, single-purpose.
- Test waits for event, never for time: slow machine must not fail it. `eventually`, `hears`, `heard`, `says` wait; `LATE` is one limit for all, only hang reaches it. Rule about time = `pass` moves server's clock (file in `NUTHATCH_TEST_CLOCK`, debug builds only), once just before its end, once just after.
- Server line that no test expects fails that test. Test makes trouble = it names line with `may_say`.
- `tests/answers/session.txt` = every route, whole answer, what other devices hear. New route or field = new lines there: `ANSWERS=write cargo test --test answers`, then read diff as app would.
- New assertion: put defect in, see test fail, then keep it.
- Dependencies latest stable. Official actions pinned to `v{major}`. Other CI downloads pinned by version and SHA-256.
- Rust version = the one Verus is built with (`version.json` in its release): `cargo verus` refuses a crate with higher `rust-version`. `rust-toolchain.toml`, `Cargo.toml` `rust-version`, `Dockerfile` and `VERUS_VERSION` in `quality-gate.yml`: change together.
- Icons = redirect to icon server (`icon.rs`): app fetches, server does not. Private names, and names next to vault's own, never leave: globe.
- Only outbound requests = phone push to Bitwarden's relay, off unless ID and key are set. Relay gets ids, times, kind of change, phone's address: nothing more, ever. It keeps addresses, server does not. Be polite to it: one call per user and 5 seconds, back off up to an hour. Phone registers once a day (iOS) or a week (Android): refuse address when push is off, or turning it on later does nothing for a week.
- No organizations, Send, emergency access, SSO, admin web page. Operator work = CLI on host.
- Bitwarden's `sdk-internal` unmodified, only on page: both files served as published (`sdk.ts` loads them by address, bundler never touches them), server crates never depend on it.

## 8. Page: account and break-glass vault

- React, Vite, plain CSS. Look, small controls, loading rules = `frontend/src/kit/`, same files as in Lynx, Serval and Eider. Read its `README.md` before any screen work. Change there = same change in all four. No Tailwind, no web font, no second icon set.
- Every read = `Source` (`sources.ts`, `vault/source.ts`), shown by `useAnswer`. No loading flag, no fetch in component.
- Break-glass vault = for when app is newer than server, or no app is at hand. Strict read-only: `src/vault/` can import nothing that writes, ESLint refuses. No code there that creates, edits or deletes, ever.
- `vault/item.ts` decides what item shows. Total: every text of item ends in one place, unknown members too (hidden, under own name). New item type works without change; `RULES` only gives better labels and order. `item.test.ts` checks it on 20,000 random shapes.
- What cannot be opened says so. Never shorter list, never empty item. SDK calls item empty when it does not recognize sealed data: `Opener.open` refuses that.
- Apps seal item as whole (`data`): SDK opens it. Older ones seal each member: page opens those itself, because SDK drops damaged member and reports success.
- One item at a time: SDK rejects whole list over one unknown type.
- Vault opens in slices of 12 ms, favorites first. List draws rows near screen only (`Long`, rows are 60 px). Check change with 2,000 items and CPU slowed 4 times.
- Item page opens its item alone. Password of list line is opened on copy, not kept.
- Backup = Bitwarden's password-protected export, made on page: `vault/export.ts` (pure), `lib/protect.ts` (seal), `vault/backup.ts`. Apps import it; e2e compares it with app's own export and imports it. SDK can export too, but drops bank accounts, licenses, passports and damaged items in silence: unused. Backup names what it lacks. No place for attachments in format: page says so.
- Backup needs passkey touch under two minutes old: whole vault leaves at once.
- Browser keeps date and vault revision of last backup, nothing else, ever. Revision is read before items: page never hides a change.
- Address after `#` = place, never sent to server. Item ID stands there, name and search text never.
- Keys go when tab closes, signs out, reloads (`pagehide`), or session ends, by clock (`api.ts`). Server is not told: it keeps nothing of page.
- Page never renews its session: next passkey touch brings next one. Touch for removal or backup asks for passkey that signed in, and refuses another account's.
- Links in items: only `http` and `https` become links.

## Licence

- Nuthatch = MIT: source, binary, image, `Cargo.toml`. README caveat about SDK stays one line.

## Commands

```bash
cd frontend && npm ci && npm run verify      # first: server embeds frontend/dist. Lint, tests, build
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres   # user may create databases
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
scripts/check.sh                        # proofs; verus and cargo-verus on PATH, version in quality-gate.yml
cargo bench --target x86_64-unknown-linux-musl
npm ci --prefix e2e
EXTENSION=<unpacked extension> DESKTOP=<bitwarden-app> node --test --test-concurrency=2 e2e/*.test.mjs
```

## Layout

| Path | Holds |
|---|---|
| `crates/core/src/model.rs` | State, requests, `decide`, `alter`, as mathematics |
| `crates/core/src/theorems.rs` | What must hold of model |
| `crates/core/src/state.rs` | State that runs, proved equal to model |
| `crates/core/src/engine.rs` | Users in memory plus their rows: serve, seal, open, fold |
| `crates/core/src/{wire,token,table}.rs` | Records, sealed statements, map |
| `crates/core/src/{stdlib,crypto}.rs` | Trusted: std where `vstd` is silent; AWS-LC and BLAKE3 |
| `crates/server/src/net.rs` | Loop: requests, sockets, timeouts |
| `crates/server/src/net/{conn,saves,copies}.rs` | One connection; saves and lost sessions; who is in memory, room |
| `crates/server/src/memory.rs` | What things take in memory, limits |
| `crates/http/src/{request,response,websocket,multipart}.rs` | HTTP/1.1 as bytes: request up to its body; response, written in place; WebSocket frames; file in a form |
| `crates/postgres/src/{session,target,error}.rs` | PostgreSQL client: session and its batches; where database is; what went wrong |
| `crates/server/src/{http,hub,json,text}.rs` | Headers and answers of this server; SignalR over WebSocket; JSON; ids and dates |
| `crates/server/src/{api,account,vault,page}.rs` | Routes; accounts, sign-in, devices; items; page files, listed by `build.rs` |
| `crates/server/src/{app,icon,phone,webauthn}.rs` | What handlers share; website icons; phone push; passkey responses |
| `crates/server/src/{store,db,reader,parts}.rs` | Sessions with PostgreSQL; saving users; reading and folding them; attachments' contents |
| `crates/server/src/{file,transfer}.rs` | Attachments: entries; one file through one connection |
| `crates/server/tests` | Real binary over TCP, software passkey |
| `frontend/src/{session,keys,passkey,api,sdk}.ts` | Who is signed in and what their keys do; SDK calls; WebAuthn; requests; loading SDK |
| `frontend/src/ui`, `frontend/src/vault` | Account screens; vault, read-only |
| `frontend/src/kit` | Look and loading shared with Lynx, Serval and Eider |
| `e2e` | Official apps; `world.mjs` = server, proxy, websites, browser |
| `frontend/icon/mark.svg` | Icon source. `frontend/scripts/icons.sh` makes `frontend/public` from it; `face.tsx` repeats its paths |

## Commits and releases

Work on `main` of MooseAgent/Nuthatch; reaches BTreeMap/Nuthatch by PR. Quality Gate green before PR.

Conventional Commits. Imperative, capitalized subject, 70 characters max. Body wrapped at 72, says why. Small commits, each one checks. End every commit with:

```text
Co-authored-by: Joe Fang <25814618+MinecraftFuns@users.noreply.github.com>
Co-Authored-By: Claude <noreply@anthropic.com>
```

No tool, session or tracking links in commit messages.

Published release immutable: tag and assets frozen. Create draft, attach every asset, check, publish last. Mistake = new version.
