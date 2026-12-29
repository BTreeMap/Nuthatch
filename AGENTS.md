# AGENTS.md

Nuthatch = self-hosted Bitwarden server. Passkey only, personal vaults only. Rust core verified in Verus. Goal: rules that guard vault proved on code that runs.

State: server, page (account, read-only vault) work. Tests run official Chromium extension, Linux desktop app and Android app, and own code of both phone apps: iPhone's with its SDK, Android's as far as it talks to server. Not built: vault key rotation on page (core has it, proved; must send new key and name of every attachment entry too, and leave account key and slot key in `wrapped` as they are). Not tried: iOS on a phone, Safari itself, extension in Firefox, desktop on macOS and Windows.

## How to use this file

- Principle = who relies on app, for what, and why they cannot guard it themselves. Ranked by how hard harm is to undo: earlier wins.
- Line under it = what principle already decided here, or fact code cannot show: outside behavior, hazard, measured cost. Line and principle disagree = principle holds, fix line.
- Case without line: ask principle's question, decide. Add line, with its reason, only if next change would decide wrong without it.
- Rule seems wrong for case: say so. Never work around it quietly.
- Fact changed = edit line in place. No history: git keeps it.
- Common principles hold same lines in Lynx, Serval, Eider and Nuthatch down to "Here". Change there = same change in all four.

## Principles

1. Server never holds key that opens vault. Vault holds every password user has. Server that cannot open it cannot leak it, whoever breaks in or asks. Ask: could server, its log or a dump of its database open vault with this, and does any third party learn of it?
2. Saved vault stays whole and readable. Rows are only copy of what user saved, sealed with keys server lacks: nobody can repair them later. Ask: does every row that any earlier release wrote still read back as same user, and is answer same when memory was empty?
3. Only passkey, device secret or approval makes session. Session reads and changes whole vault. Ask: who vouches for this caller, and what does wrong one get?
4. What guards vault is proved, on code that runs. Test shows cases, proof shows all; proof of model that code does not follow shows nothing. Ask: does theorem state rule in its own words, and is proved function the one that executes?
5. Official apps work unmodified. Apps are Bitwarden's: nobody here can change them, and user's devices update them unasked. Ask: did released app run this path, or did I only read its source?
6. Every claim is checked. Code changes and sentence stays: claim that nothing checks turns false unseen, and next change builds on it. Ask: what would show this false, and did I see it fail?
7. Request does only work its answer needs; no change makes any path slower. Cost is paid on every request, forever. Loss too small to notice is never found later, so only line that holds is none. Ask: what is least this answer needs? Is new path subset of old work, or where is measurement?
8. Nothing without need. Every line, dependency, setting and word is read, kept up and open to attack while it exists; second copy of a fact goes stale. Ask: does problem exist, is this simplest answer, where else is it said?
9. Interface is calm, exact, consistent. Person reads screen in middle of other work, often on phone: each word, movement and difference between apps costs attention, lost input costs work. Ask: does person need this to act now, and what of theirs is lost if it fails?

## 1. Server never holds key that opens vault

Server stores bytes it cannot open:
- Vault items, wrapped keys, passkey key sets = opaque bytes. Server never decrypts them; reads only JSON member names of item to separate its own from app's.
- No recovery code, no escrow, no operator bypass: each would be second key. Page asks for second passkey right after first.
- Account encryption version 2 only. Item = one encrypted blob, opened by SDK. No other version or item format exists here. Daily app run proves it.

Keys stay in page, and go when it goes:
- PRF output never leaves browser. `passkey.ts` builds JSON sent to server field by field. Vault key and account key never leave `session.ts`: screens get functions, not key.
- Account key (`lib/accountKey.ts`) = Nuthatch's own, for what has to open without Bitwarden's keys or without server. Not Bitwarden's `AccountKeys`. Made with account, never changes. Passkey has two keys: unlock key opens account key, slot key opens slots in files. Server keeps two wrapped keys with each passkey: account key under unlock key, slot key under account key. So every passkey reaches account key, and account key makes slot for a passkey that is not there. Passkey without both is refused.
- No key protects itself: slot key never leads back to account key or unlock key.
- New use of account key = new name in `Use`. File for user holds its own key only, wrapped for each passkey: whoever opens one file opens no other. Account key, even wrapped, goes to server alone.
- SDK makes account keys only through call that posts them. Page answers that call itself (`makeAccount`); only wrapped keys go on to `/api/join`.
- Keys go when tab closes, signs out, reloads (`pagehide`), or session ends, by clock (`api.ts`). Server is not told: it keeps nothing of page.
- Vault leaves page only as sealed file (backup), or item by item on click. Backup, and password of one, need passkey touch under two minutes old: whole vault leaves at once.
- Browser keeps of last backup: date, vault revision, when newest passkey was added. Nothing else, ever.
- Address after `#` = place, never sent to server. Item ID stands there, name and search text never.

Third party learns least:
- Page policy: `default-src 'none'`, own files only. No third-party script, font, analytics.
- Icons = redirect to icon server (`icon.rs`): app fetches, server does not. Private names, and names next to vault's own, never leave: globe.
- Only outbound requests = phone push to Bitwarden's relay, off unless ID and key are set. Relay gets ids, times, kind of change, phone's address: nothing more, ever. It keeps addresses, server does not. Our name for a phone holds its time of sign-in, as Bitwarden's own IDs do, and stays when app signs in again: relay picks phone's hub by that time, and wrong hub never answers. Be polite to it: one call per vault or phone and 5 seconds, back off up to an hour. Phone registers once a day (iOS) or a week (Android): refuse address when push is off, or turning it on later does nothing for a week.

## 2. Saved vault stays whole and readable

Rows = truth, memory = copies:
- PostgreSQL 18 or later, nothing else. `nuthatch_log` = users, row = `(owner, version, body)`, versions one apart. First row = whole user, each later one = changes of one save. Layout in `engine.rs`, records in `wire.rs`. SQL only in `db.rs` (saves), `reader.rs` (reads, folds), `parts.rs` (attachments).
- User may leave memory any time between saves, comes in only through `engine::open`. Missing copy changes speed, never answer: proved for core. Rest of server = `tests/memory.rs`: same requests to two servers, one of which drops half of its users after every turn (`NUTHATCH_TEST_FORGETFUL=1`, debug build only). CI runs every server test that way too. Lists in answers have no order: page and apps sort.
- Reader reads only who is not in memory: checked right before each read, and only finished read brings users in. So nobody writes rows while they are read. Same user can be wanted under several names (`Who`).
- Never hold index over all users. Address and sign-in request lead to user through database (`Who`); indexes cover users in memory only.

What is in rows is permanent; add, never change:
- Record tags and field order (`wire::fields`), first byte of item, `Head` and `Entry` layout, `PART`, public key first byte (`webauthn.rs`), field names of structs kept in `info`, `profile`, `keys`, `wrapped`. Other row layout = other `FORMAT`, old one stays readable.
- Rows hold deltas, not requests: code of `decide` may change, meaning of old delta may not.
- Purpose string of `Key::derive` = permanent and unique.
- Backup is opened years later, maybe without database: its form, names in `accountKey.ts` and `backup.ts` = permanent too. Tests hold values, `docs/operations.md` definition.
- `Delta::Leave` and `Delta::DropPasskey` (ends every session too) = old rows: read, never written. Nothing deletes an account.

Answer goes out only when its row is on disk, and never on a guess:
- Commit, then answer. Session sets `synchronous_commit = on` itself.
- Row is saved only behind the row its writer knows. Key `(owner, version)` alone is not enough: folding frees low versions, and writer with old copy fits in there.
- One save = all users with changes, one commit. Every statement says how many rows it touched: none = only that user is in doubt. PostgreSQL error = everyone in that save is.
- User in doubt leaves memory and is read again. Then per answer: its row is there (begins with `tip`) = goes out. Row was never sent or is not there = 503, could not save. Nobody can tell (other server wrote since, rows are unreadable) = 503, may not have been saved. Never guess, never answer first.
- Proved: `Engine` keeps score, `protocol.rs` takes server, database and other server through every order of events. Left to server: what follows from a change (answer, push, contents to delete) is noted with `Engine::shown` at once after change, never later in turn, since session may be lost in between, and leaves only when `waits` says no.
- Lock on whole database stays: no check at save stops second server from answering out of old copy. And lock is free again only once lost session's commit has happened or never will: so lock first, then read. Pooler breaks this: connect directly.
- Lost connection = all three closed, everyone out of memory, uploads over. Thread opens new `Store`. Requests wait in their input buffer, 503 after `PATIENCE`.

Damage stays where it is, and is never covered up:
- No change touches two users. Only thing they can meet in = `nuthatch_address` (email, owner), written in same statement as join.
- Row changed, missing in between, or of another user = that account is shut, others go on. Nothing of it is deleted, attachments neither.
- Fold = user's rows up to a saved one become one row. Made from rows alone, each checked, never from memory: else damage gets a fresh checksum. Proved: changes nothing at any time, whatever was added behind meanwhile. Takes place of newest of them, only if that still begins with same `tip`, so newest row never goes away. Old rows go by `DELETE`, never `TRUNCATE`: a dump under way must see them.

App's copy may be last one, and app deletes it when it is signed out:
- Session that server does not know = signed out, or database is empty or older than sign-in. Absence proves neither. Only record that this very session was ended orders deletion. Vault kept too long can go later, deleted one never comes back.
- So two decisions. Refuse service whenever session is not proven live. Order deletion only when its end is proven, else 503.
- Proof needs refresh secret: access token names device, which may have signed in again. So order goes out at renewal alone: `Resp::Ended`, `Reply::ended`, 400 with `invalid_grant`. Second way = sign-out notification, once sign-out is saved.
- Apps take as order: `invalid_grant` at renewal; 401 or 403, at renewal (phones) or elsewhere (extension, desktop); other security stamp; revision below zero. So 401 = account page only, which keeps nothing (`is_page`); 403 = never. Test client fails on any other (`Asks::accept`).
- Ended session = hash of its secret, kept until its device signs in again. Fold writes it as `Enter`, then `DropDevice`.

Attachment is whole or absent:
- Attachment = entry in log (`file.rs`) plus contents in `nuthatch_file` (`parts.rs`), raw bytes, one part per page, own connection. Entry says whole only after all parts are in; parts go only after log without entry is saved. So crash leaves only parts nobody names. `Loop::clear` deletes them, first time user is in memory in a session and after a refused save; user has unsaved change = after that save. Until it has, upload starts with a delete: leftovers would refuse same file. That connection does not wait for disk: log's next commit flushes all WAL before it.
- App keeps answer to announcement (`attachment/v2`) as its copy of item. So item changes there; end of upload changes only entry. Item changed at end = app's next edit refused.
- Versions of one item never share a second, account revision rises with every change. Some apps cut revision to seconds, so core compares seconds.

## 3. Only passkey, device secret or approval makes session

Server keeps no session table: token says all, and what is not kept cannot leak or go stale.
- One record per device. Token = 57 fixed bytes plus 32-byte tag, third part of a JWT-shaped string; first two parts only for apps, server never reads them.
- App's token names user, device, epoch, expiry. Epoch bump ends every session, clears requests to join.
- Challenges and invitations = signed statements, never stored. Challenge works once: passkey remembers newest it answered. Invitation holds account id and hash of email address, address itself stands next to it in link. Used invitation = account exists; no other record.
- Requests to join are saved like all else, at most 16 per user. Id = first 8 bytes of user's id, then 8 random: leads to user without a table.

Page proves presence, app proves device:
- Page or app = origin in passkey's response (`webauthn::check`): browser writes it, passkey signs it.
- Account page = no device: no record, no refresh token, no socket. Its token names time of passkey touch instead, ends 15 minutes later. Page never renews it: next passkey touch brings next one.
- Adding, removing passkeys, rotation = page only, touch under two minutes old. App never can: its token travels in address of `/notifications/hub`. Touch for removal or backup asks for passkey that signed in, and refuses another account's.
- Removing passkey ends no session: user signs devices out one by one. Rotation ends all.
- No password anywhere. Approved device signs in with password grant's wire shape; its password field holds access code only.

Identity comes from token alone:
- Request identity comes only from `App::claims`, except link to one attachment: signed, 5 minutes, apps follow it without token. Handlers see vault only through `State::session`. Never take user id from body or path.
- Stored secrets and access codes are hashes, compared as hashes: plain `==` leaks nothing useful by time. Raw secret comparison = `Key::check`.
- Incoming = plain HTTP/1.1. TLS, client certificates = proxy's work, never trust what proxy checked. Proofs hold without it.

## 4. What guards vault is proved, on code that runs

- `decide` reads one user and answers, `alter` is only function that changes one, for requests and for rows alike. Both proved equal to `model.rs`. No clock, randomness or I/O inside.
- `seal` and `open` proved to fit: what one says to save, other reads back as same user.
- Theorems about model in `theorems.rs`, about saves in `protocol.rs`. Theorem states wanted property in own words; never reuse predicate that code checks: proves nothing.
- New rule = new theorem plus broken variant in `scripts/check.sh`.
- Prove own logic, trust std. Std has the operation = call it, never rewrite it to get a proof. `vstd` specifies it = use that. It does not = state the assumption in `stdlib.rs`: one line of std, one ordinary test.
- Trusted code only in `stdlib.rs` and `crypto.rs`; `check.sh` enforces. No `admit`.
- Trusted outside proof: `webauthn.rs`, `db.rs`, routing. Keep small; move rule into core when it guards vault.

## 5. Official apps work unmodified

Only run of real app is evidence:
- Reading app source is not evidence: released build differs from source tree.
- Every app is tested in two releases, on every change and every day (`scripts/app-tag.sh`). Newest = latest release. Oldest = oldest we support, last release of monthly version before. Never pin them: apps update unasked, and a pin goes on passing with apps nobody has.
- Why these two: new monthly version comes every 3 to 5 weeks, stores have it within days. Bitwarden's own promise = apps and servers up to two monthly versions apart, both ways (contributing.bitwarden.com, "Version compatibility"). New app on old server is what breaks: Vaultwarden had to update for apps of 2026.7, 2026.8 and 2026.12.
- Code only for older apps goes once oldest is past them.
- `VERSION` in `api.rs` = Bitwarden server that we behave like. Its next monthly version is out (`scripts/app-tag.sh newest server "v*"`) = compare both tags in `src/Api`, `src/Identity`, `src/Notifications`, do here what personal vaults need, raise it. Tests do not show this: apps hardly look at version, and new rule of their server breaks nothing here.
- `OLDEST_APP` next to it = oldest app that can sign in, one number for all apps: version is all they say about what they can do. First release of oldest monthly version we test, or Bitwarden's own limit if later (`src/Core/KeyManagement/Constants.cs`). Goes up with `VERSION`. Person reads "Update the app" only in answer to `connect/token`, and in extension to `assertion-options`: other refusals show as "An error has occurred".
- Newest fails, oldest passes = Bitwarden's release did it, and people have it within days. Fix first, then own change.
- `e2e` = what people do with official extension, desktop app and Android app (emulator), and with iPhone app's own code, behind TLS proxy. New path = new step there. Run before claiming app works. Apps reach this machine only: Bitwarden's live flags change their screens. Flake may be server's: reproduce with 3 runs at once.
- `phones/` = own code of both phone apps, unchanged, on small stand-ins for what iOS and Android give it. Runs without a phone, so test can lose any request and end app at any moment. iPhone's has its real SDK, built for Linux from commit that app was built with, so what it saves is what app saves. Proves nothing about what is a stand-in there: screens, keychain, delivery of push, and Android's encryption, which e2e has.
- Next release of phone app may need more: compiler, or program that stops with a name, says what stand-in lacks. Add that, nothing else.
- Policy or flag needs run in each app it goes to.

App cannot be told what server lacks, so hide it or refuse in words app shows:
- Apps obey policies of an accepted organization and show it nowhere (`POLICY_HOLDER`). No PIN where passkey signs in; PIN stays where sign-in needs approval. Not hidden = 400 with one sentence, app shows it.
- Premium always on. `creationDate` stays old: young account = setup cards and extra requests.
- Export in app needs code that Bitwarden emails. Page shows it. Made from time and user, never stored; guards nothing on server.
- Apps promise trash is emptied after 30 days: sync does it.

What apps do, found by running them:
- Android opens vault after approval only when token answer has `Key`, and as trusted device would ask for approval after every lock: it gets `KeyConnectorOption` instead. Apps differ in case of request names: Bitwarden's server ignores it.
- Android hides attachment whose `url` in item is null.
- Store item members server does not own exactly as sent, unknown kinds too. Item without `type` is refused: iPhone app's whole sync would fail over it.
- iOS writes `/` in JSON as `\/`, and base64 is full of them: text may come escaped, never borrow it as `&str`.
- RP ID = exact hostname of `NUTHATCH_ORIGIN`: extension derives it from server URL. Permanent; changing it locks every vault.
- App syncs once SignalR handshake is answered. Device signing in: answer 3 seconds after its last sync. Sooner = two syncs meet, extension 2026.11 shows empty list. Later = sync takes back what user just saved. Any other device: answer at once.
- Push carries item's revision, never clock: apps skip news no newer than own copy.
- Answer lost on its way = same bytes come again, and app tells nobody: Chrome does it by itself when connection is reset, or silent for 10 s after a pause (phone in tunnel). Sealed item never has same bytes twice, so same bytes = same request: done once, answered as first time. New thing: id = hash of request that makes it (`App::named`), never random. Edit: proved (`sent_twice_made_once`). Delete of what is gone = done. Upload of a file that is here = done: refused, app takes it for a failure and deletes file.
- Person who presses Save again after an error seals item anew: other bytes. Edit is refused, new item is there twice. Server cannot tell: never accept such edit, other device may have read first one.
- App moves own copies when folder goes or many items move, and no answer names a new revision. So item keeps the one that apps know (`Head::known`): else its next edit is refused on every device until a full sync. Folder that is gone when item names it = none.
- Import names folder by id when user chose one to import into, or file is Bitwarden's own: folder that is there is used, any other is made anew.
- App skips news with own name on it. So refused edit = its copy is old and stays old: server tells that device alone, without name, and it fetches item.
- Extension closes its socket when nobody touches computer for 5 minutes; connects and syncs at once when person is back. Socket lost otherwise = it tries again once, after 2 to 5 minutes. That try fails = no other (2026.11.2: `scheduleReconnect` in `signalr-connection.service.ts` takes failed try for one still waiting) until person was away or browser starts again. Meanwhile it shows old copies, and edits of those are refused: not server's fault.
- Extension's first sync lost, because server went just then = its window stays empty until next one, 2 to 5 minutes later: first screen waits for what a sync brings.
- Chrome holds back extension's requests to an address that answered 500 or 503 more than twice: under a second at first, 15 minutes at most (`ERR_TEMPORARILY_THROTTLED`; `extension_throttle_entry.cc` in Chromium). Nothing reaches server then, app shows a network error.
- App asks for revision of account and compares it with own clock at last sync. Clock ahead = it misses what others did while it was away, until person presses Sync now. Phones note end of a sync, not time of its answer: change in between is missed too, until next one.
- Two changes that meet inside an app: one is lost there, until it syncs over a later change or person presses Sync now. Extension's window and background each read, change and write whole list of items (`state-base.ts`). News that comes while app works through a sync gets that older answer again, and counts as synced (`default-sync.service.ts`). Seen with extension and desktop app when several devices change a vault many times a second. Bitwarden's server has it too.
- Attachments: 100 MB each (phone apps' limit, and Cloudflare's), 5 GB per account (Bitwarden Premium's). Apps cannot be told a lower number, so server refuses at announcement.

Client is someone else's software, value may be pasted from anywhere: honest one is never refused, never cut.
- Input: take all that standard allows, and some drift: longer, padded, other case. Refuse only what no honest client sends, such as NUL, which PostgreSQL text cannot hold: 4xx, never 500, and honest request pays nothing for check. Output: exactly as standard says.
- Length = one `len()` where value is saved, in server only. Bytes: name 256, line 1,024, note 16 KiB, link 64 KiB, text 8 MiB. Page allows a quarter in UTF-16 units (`SIZE` of `noiseless`) and says when text is longer; never `maxLength`, which cuts pasted text unseen. Columns = `text`, no length. What software makes (id, key, token) = its own format, no size here. Whole request = twice largest honest one, at least.

## 6. Every claim is checked

- Strongest check that fits: type (runs every build), test (every push), proof or model where app has one, measurement (dated, with its conditions). Sentence in docs = weakest: nothing runs it.
- Type: wrong state cannot be written. Exclusive states = enum or `readonly` discriminated union, matched exhaustively. Outside value = parsed once at boundary, into type that only parser builds. Checker complains (borrow checker, `react-hooks`, `typescript-eslint`) = shape is wrong: change shape, never `.clone()`, `Arc`, `Box<dyn _>` or `eslint-disable` to quiet it.
- Failure = value (`Result`, `?`), never swallowed. Setting that does not parse stops start: default would claim that setting is in force.
- Changed behavior = test in same change, at lowest layer that has it. New assertion: put defect in, see it fail, then keep.
- Test waits for event, never for time. To show that something does not happen, first wait for moment it would. Flake = defect, in test or app: find cause, never retry or sleep longer.
- Docs and comments say what is true now: no "was", "previously", "no longer", no decision dates. They claim nothing beyond what ran or was proved. What script can compare with code, script compares.
- Done = every command under Commands passes.

Here:
- Proof claims in README and `docs/operations.md` = what `scripts/check.sh` checks. App support = what ran: section 5. What did not run is not mentioned there: reader looks for what works.
- Server tests (`crates/server/tests`) = real binary over TCP, software passkey. `eventually`, `hears`, `heard`, `says` wait; `LATE` is one limit for all, only hang reaches it. Rule about time = `pass` moves server's clock (file in `NUTHATCH_TEST_CLOCK`, debug builds only), once just before its end, once just after.
- Server line that no test expects fails that test. Test makes trouble = it names line with `may_say`.
- `tests/histories.rs` = devices ask at once while server is killed, sessions end, saves are refused. Model in it is written from what apps expect, never from server's code. New route that changes vault = new `Op` there. Change to saves, copies or attachments = `HISTORIES=200`, and once with `HISTORY_CRASH`.
- `tests/lives.rs` = phones at random: person, other device, push, sleep, broken connections, server starts again. At end phone shows what server has. Needs a program from `phones/`, so it is ignored without one. Change to sign-in, sync or saves = `LIVES=300` with both.
- `tests/answers/session.txt` = every route, whole answer, what other devices hear. New route or field = new lines there: `ANSWERS=write cargo test --test answers`, then read diff as app would.
- Test never looks for free port by bind and close. Program that other thread starts holds copy of listener from fork to exec: connects succeed, then all reset. Server binds port 0 and prints it. Printed line = ready. Connect that succeeds = not proof.
- `vault/item.ts` is total; `item.test.ts` checks it on 20,000 random shapes. e2e compares page's backup with app's own export, imports it, and opens one with a passkey alone after database is lost.
- Check that cannot fail looks like any other. Playwright's `waitForFunction` takes any promise for yes: async = `until` (`e2e/world.mjs`). `count()` is 0 before screen is drawn: first wait for what stands next to it.
- Larger change to tests = see them fail again: plant faults in server (`cargo mutants --list --json --diff` makes them) and page, change what tests expect. Fault that nobody notices = missing check, or code without need.
- App that made a change is no witness of it: it shows its own copy. In e2e, look on another device, on a website, in a file.
- Every e2e test has same judge (`e2e/judge.mjs`), whatever its steps look at. It holds what apps asked for and were told (`model.mjs`, written from requests, never from server's code) against what server has after each change and after a restart, and that against what each app keeps, though nobody pressed Sync. Refused request = failure too, and account page that still waits for something at the end. Test makes trouble = it names line with `expect`.
- App writes a request that model does not know = it says so. Learn what app means by it, then add it.
- Judge reads every item in server's answers: one that is not a blob of version 1 fails its test (`isBlob`). Then an app writes something new: learn what, in its SDK, before changing anything here.
- `e2e/page.test.mjs` = page with no app at hand, in Chromium, Firefox and WebKit (`ENGINE=`). Only Chromium lets a test hold passkeys, so `passkeys.mjs` (same file in Eider) stands in for a password manager there: prompts of other browsers themselves are not tried.
- `e2e/shop.mjs` = website that checks password, one-time code and passkey's signature itself. What app fills in is right when shop lets person in.
- `e2e/fuzz.mjs` = all apps of one account at once, clicked at random, awkward text in every field; then again while answers get lost and server is killed. App that is signed out though nobody wanted it = failure too: its copy is gone. Same seed on every change, new one every day. Reaches little = fails: screens changed, fix `drivers.mjs`. Seed repeats choices, not timing: on failure, journal in log tells what happened.
- `e2e/vaults` = accounts as server and apps stored them, with passkey and app's own export. Page and every app open all of it. `e2e/save.mjs` makes newest one again until first real vault exists. After that none changes, ever: new format = new folder.
- `src/vault/` can import nothing that writes: ESLint refuses.

## 7. Request does only needed work

- Bound first: name least work answer needs (its system calls, its one query, O of what changed), keep path there. Judge against that floor, not last release: creep hides in small steps.
- "No slower" = by construction (new path does subset of old system calls, database round trips, allocations, locks, shared writes) or by measurement: both builds, one machine, ABBA order, server CPU per request. Requests per second depend on client and neighbors. Commit body says which.
- What depends on stored value alone = computed once, at write or load.
- Allocator = Microsoft's `mimalloc` crate on every target: musl's malloc takes one lock for all threads. Default features: `secure` slows it to catch heap bugs that safe Rust already prevents. New version = benchmark before merge.

Here:
- Floor = bare loop with same bytes and same commit. `cargo bench` prints both. Judge change by `over` and `ratio`, on musl target. Two builds: `NUTHATCH=<binary> cargo bench`, ABBA order, compare best and range.
- One thread serves, one `epoll` loop (`net.rs`). Turn = read all, run all, start save, send what may leave, then close dead sockets. No locks, async runtime. Nothing blocks once serving. What takes longer as vault grows and is no answer = reader's work.
- One save at a time; changes made meanwhile share next one. Next save starts before answers of last one are sent.
- Answer waits only while its user has unsaved changes (`App::shown`): others cannot show in it, that is proved. `App::here` and `App::user` = only ways to a user; they note whom answer is about. Same for live updates.
- Request lacks something (`Need`: user, room in memory, fold): handler returns before it has done anything, loop runs request again once it is there. So: first look at user and ask for room, then act.
- Reader (`reader.rs`) = thread with own connection. One job at a time: up to 64 users, or one fold, in turn.
- Changes behind first row over half a vault (`is_piled`) = user's next change waits for fold. Else fast writer outgrows what can ever be read again.
- One limit for memory (`NUTHATCH_MEMORY`); `memory.rs` says what things take. Large thing = counted before it is there: body, answer, file transfer, reader's work. No room: users go, longest unused first, but never one with unsaved change. Room = nobody goes. Still none: request waits, 503 after `PATIENCE`. New large thing = count it, then `MEMORY_SECONDS=30` with release build in `NUTHATCH`, run `memory_stays_within_its_limit` (`tests/memory.rs`; others there need debug build).
- All other limits follow from that one (`Limits`): vault = an eighth, 256 MB at most, by `memory::size`, which also bounds answer that shows all of it. Then whatever largest vault needs fits, one thing at a time. Other ratio = `tests/memory.rs` with `MEMORY_MB` at 192 and 2048.
- Size of one file costs others nothing: pieces. File goes through in chunks of 32 parts, at most two in memory per connection. Next chunk is asked for only when app took last one.
- Response body is written straight into connection's buffer, length patched after. One spare buffer kept by loop.
- Work once per item at write, not per sync: item stored as ready JSON, cipher front = template.
- Token check = one MAC, no JSON.
- Phone push = own thread (`phone.rs`), work goes over bounded channel, never waited for, dropped when full. What fails waits alone, and is not given up: 500 and silence look same whether relay is down or cannot take one phone (both seen 2026-12-27). All wait only when relay lets nobody in: no token, 401, 403, 429. No other threads stay; one more opens lost database session.
- mimalloc keeps freed memory for a while: fast. Over half of limit in use = it gives back at once.
- Page: vault opens in slices of 12 ms, favorites first. List draws rows near screen only (`Long`, rows are 60 px). Check change with 2,000 items and CPU slowed 4 times. Item page opens its item alone. Password of list line is opened on copy, not kept.

## 8. Nothing without need

- First check that problem exists, then simplest design. Prefer deleting to adding. One implementation per concern. Abstraction only for second real use. Files small, single-purpose.
- One fact, one place. So no `.env.example`. Copies that cannot be avoided are named under "Here" and change together.
- One maintainer, four apps: same problem = same solution, same name, same words; difference needs reason. Same outright: UI kit (npm package `noiseless`: change it in BTreeMap/ui, then raise it here), `frontend/icon/icons.sh`, names in `docs/`, shape of `docker-compose.yml` and `.env`, input sizes.
- Linux only: no code, CI job or binary for another system.
- Image = `scratch` and one static musl binary; runs as plain user, read-only, without capabilities. New runtime file only if binary cannot run without it. arm64 binary is non-PIE (Rust aarch64 musl has no static-pie): accepted.
- Dependencies latest stable, none unused, no unused feature, test-only crate under `[dev-dependencies]`. Official actions pinned to `v{major}`.
- Config = environment variables only. New or changed one: code that reads it and table in `docs/operations.md` together. Into README only if every deployment needs it.
- Comment = reason code cannot show: outside behavior, order, hazard, stored format, unit, measured cost. Try better name first. Caveman, one line, about ten words. Never restates name, type or next line. No banners. Doc comment same, unless tool prints it (clap help).

Here:
- Image holds `/nuthatch` alone, uid 65532: roots for relay's TLS are in binary.
- Settings in `crates/server/src/main.rs`.
- No organizations, Send, emergency access, SSO, admin web page. Operator work = CLI on host.
- Crypto in one module (`crypto.rs`). Hash, MAC, key derivation that only server reads = BLAKE3: tokens, challenges, invitations, links, export code, stored secrets, rows, page tags. Others fix it = theirs: SHA-256 (WebAuthn), SHA-1 (WebSocket). Signatures, randomness = AWS-LC. Page = WebCrypto, standard constructions: HKDF-SHA-512 and AES key wrap for own keys. Exceptions: `postgres-protocol` signs in to database with its own; TLS to relay = rustls on AWS-LC, Mozilla roots, inside `ureq`.
- `unsafe` forbidden in `server`, `http` and `postgres` crates.
- `crates/http`, `crates/postgres` know nothing of Nuthatch: no route, no SQL, no key. `http` = bytes in caller's buffers, no I/O. `postgres` = one socket, no thread; `Session` waits, `Nonblocking` never does. Which headers, statements and settings this server wants = `http.rs`, `store.rs`, `db.rs`, `reader.rs`, `parts.rs`.
- Bitwarden's `sdk-internal` only on page, exact version from npm, never patched: bundler minifies its script, WebAssembly served as published. Server crates never depend on it.
- Copies that change together: Rust version in `rust-toolchain.toml`, `Dockerfile`; `VERUS_VERSION`, `VERUS_SHA256` in `checks.yml` and `vstd`, `verus_builtin`, `verus_builtin_macros` in `crates/core`. Icon: `frontend/icon/mark.svg` is source, `emblem.tsx` repeats its paths.
- `rust-version` in `Cargo.toml` = Rust that Verus is built with (`version.json` in its release): `cargo verus` refuses crate that asks for a newer one, and clippy refuses functions that this one lacks. Server itself is built with the Rust of `rust-toolchain.toml`.
- CI downloads that are not official actions: pinned by version and SHA-256. Bitwarden's apps are not: section 5.
- Licence = MIT: source, binary, image, `Cargo.toml`. README caveat about SDK stays one line.

## 9. Interface is calm, exact, consistent

Who reads what:
- README = for users and operators, plain short prose: one sentence that defines app, pictures, first start, features, then what cannot be undone and limits. No implementation detail.
- `docs/` = for experienced operator or engineer, register of systems paper: exact terms, each mechanism with its cost and consequence, each number with its conditions. Sections, in this order where app has subject: Deployment model, Authentication, Authorization, Storage, Backup and recovery, Upgrades, Limits, Configuration.
- Names in `docs/`: lower case, hyphens, noun for subject, then variant. `operations.md`, `api.md`, `performance.md` (design for speed), `measurement.md` (method), `benchmarks/<date>-<subject>.md` (one record), `screens-light.webp`, `screens-dark.webp`. Title = app, then subject. New purpose = one new noun of same kind, in all four.
- README pictures = two phone screens (390x660 at 2x) side by side, rounded, transparent around, WebP quality 80. Example data only; names from outside services in their real shape. Shown screen changes = both pictures change, same PR.
- Setup = `docker-compose.yml` and `.env`. Compose file needs no edit for a setting: sets `DATABASE_URL`, stops with reason when required variable is missing, passes all of `.env`. README shows one finished `.env`; comment stands on line above value, never beside: `docker run --env-file` takes that for value.

Words:
- Text on screen, in CLI, log and error = least that works. Three jobs only: name a thing, say what a choice costs before it is made, say how to recover from failure. None of them, or screen already says it = delete.
- Standard term, one name per thing. No hype, no homely word ("bound to its hostname", not "belongs to it forever"). Heading, label = noun. Button = verb. Labels of one set = one shape. Placeholder = name of value. Server "responds" and "returns"; who runs it = "server administrator". No dash, no "(s)", no "optional".
- Full sentence only for note, question, log line, server's error. Error on screen = cause alone, one line on phone (design guide of `noiseless`, "Failing"), so server's message is written for user.

Behavior:
- Screen work: read `frontend/node_modules/noiseless/docs/design.md` first: look, waiting, failing. New class in app's own CSS only when `noiseless` has none. No Tailwind, no web font, no second icon set.
- What page waits for = `Source`, shown by `useAnswer`. No loading flag, no fetch in component.
- Nothing typed is lost; nothing on screen moves for passing state. Ask before what cannot be taken back, never before what undoes another action. Light and dark follow device.

Here:
- Names: passkey, account, vault, item, attachment, device, sign in. Refusals show inside apps: two short sentences at most.
- React, Vite, plain CSS. Sources in `sources.ts`, `vault/source.ts`.
- Break-glass vault = for when app is newer than server, or no app is at hand. Strict read-only: page that cannot write cannot damage vault. No code in `src/vault/` that creates, edits or deletes, ever.
- `vault/item.ts` decides what item shows. Every text of item ends in one place, unknown members too (hidden, under own name). New item type works without change; `RULES` only gives better labels and order.
- What cannot be opened says so. Never shorter list, never empty item. SDK calls item empty when it does not recognize sealed data: `Opener.open` refuses that.
- What SDK opens is shown. Page never judges how it was sealed: e2e does, and nobody loses a password over it.
- One item at a time: SDK rejects whole list over one unknown type.
- Backup = Bitwarden's password-protected export, made on page: `vault/export.ts` (contents), `lib/backup.ts` (form, password), `vault/backup.ts`. Apps import it. Nobody chooses password: people choose badly, and lose it. Page finds it again from file and passkey. SDK can export too, but drops bank accounts, licenses, passports and damaged items in silence: unused. Page says when backup lacks an item. No place for attachments in format: page says so too.
- Vault revision is read before items: page never hides a change.
- Refresh fails while old answer is shown: Devices and Passkeys say so over their headings, since person acts on what they show. Vault keeps quiet: read-only, read since this sign-in, next visit asks again. No heading only to say so.
- Links in items: only `http` and `https` become links. Item text is data, never code.

## Commands

```bash
cd frontend && npm ci && npm run verify      # first: server embeds frontend/dist. Lint, tests, build
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres   # user may create databases
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
scripts/check.sh                        # proofs; verus and cargo-verus on PATH, version in checks.yml
cargo bench --target x86_64-unknown-linux-musl
phones/ios/build.sh newest              # Swift. First time builds its SDK too: 10 minutes. phones/android/build.sh: Java, any GITHUB_TOKEN
PHONE=$PWD/phones/ios/.build/debug/phone cargo test --test lives -- --ignored   # or phones/android/build/install/phone/bin/phone
npm ci --prefix e2e
e2e/apps.sh newest extension desktop && node --test --test-concurrency=4 e2e/*.test.mjs
ENGINE=webkit node --test e2e/page.test.mjs                                     # or firefox. Needs no app
FUZZ_SEED=7 node --test e2e/fuzz.mjs                                            # random use
e2e/apps.sh newest extension android && node --test e2e/android.mjs             # emulator as in checks.yml
e2e/apps.sh newest extension && node --test e2e/iphone.mjs                      # after phones/ios/build.sh
```

## Layout

| Path | Holds |
|---|---|
| `crates/core/src/model.rs` | State, requests, `decide`, `alter`, as mathematics |
| `crates/core/src/theorems.rs` | What must hold of model |
| `crates/core/src/state.rs` | State that runs, proved equal to model |
| `crates/core/src/engine.rs` | Users in memory plus their rows: serve, seal, open, fold; which answers wait |
| `crates/core/src/protocol.rs` | Server and database together, in any order of events. Only for proofs |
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
| `frontend/src/lib/{accountKey,backup}.ts` | Nuthatch's own keys; form and password of a backup |
| `frontend/src/ui`, `frontend/src/vault` | Account screens; vault, read-only |
| `phones` | Programs around own code of phone apps. `pick.py` = what they take from it, `system` = stand-ins |
| `e2e` | Official apps; `world.mjs` = server, proxy, browser, phone; `judge.mjs`, `model.mjs` = what holds in every test; `shop.mjs` = website; `passkeys.mjs` = a password manager's passkeys; `fuzz.mjs`, `drivers.mjs` = random use; `vaults` = saved accounts |
| `frontend/icon/mark.svg` | Icon source. `frontend/icon/icons.sh` makes `frontend/public` from it |

## CI and releases

- Checks = `.github/workflows/checks.yml`, read rights only. Publishing waits for whole file: new check = job there, nowhere else.
- `daily.yml` = same checks on `main` every day: apps, images and machines change without us. GitHub mails a failure to whoever enabled it last, or else changed its cron line last, and stops it after 60 days without activity in repo.
- `ci.yml`, `update-container-image-tags.yml` = same in every project. Jobs that write come only from [BTreeMap/actions](https://github.com/BTreeMap/actions); its AGENTS.md has rules for rights and caches.
- Merge to `main` = version `x.y.z-date-commit`, published as pre-release once checks pass. x.y.z = `version` in `Cargo.toml`: change it, then `cargo check` for `Cargo.lock`. Never create release or Git tag by hand.
- Release = pre-release box cleared on Releases page. Image tags follow.
- Faster check still fails for every reason it failed before. Skipped, cached or narrowed so that it cannot = not a check.

## Commits

Work on `main` of MooseAgent/Nuthatch; reaches BTreeMap/Nuthatch by PR. CI green before PR.

Conventional Commits. Imperative, capitalized subject, 70 characters max. Body wrapped at 72, says why. Small commits, each one builds. End every commit with:

```text
Co-authored-by: Joe Fang <25814618+MinecraftFuns@users.noreply.github.com>
Co-Authored-By: Claude <noreply@anthropic.com>
```

No tool, session or tracking links in commit messages.
