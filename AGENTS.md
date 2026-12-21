# AGENTS.md

Nuthatch = self-hosted Bitwarden server. Passkey only, personal vaults only. Rust core verified in Verus. Goal: rules that guard vault proved on code that runs.

State: model and proofs only (`model/core.rs`). No server code.

## Docs

- README: users and operators, humanized prose, no implementation detail. This file: what next code change needs, caveman.
- Docs and comments state current truth only. No history: no "was", "previously", "no longer", no decision dates, no story of how code got here. Git keeps history.
- Line stays only while next change needs it. Settled or stale = delete. Change = edit line in place, never append correction.
- README never claims proof beyond what `model/check.sh` checks. Model proof is not code proof; say which.

## Principles

Ranked; earlier wins on conflict. Every rule below serves one.

1. Server never holds key that opens vault.
2. Stored data never breaks.
3. Only passkey, device secret or approval makes session.
4. Proof covers code that runs.
5. Official apps work unmodified.
6. Least code, least trust.

## 1. Server never holds key that opens vault

- Vault items, wrapped keys, passkey key sets = opaque bytes. Server never parses or decrypts them.
- PRF output never leaves browser. Build passkey JSON sent to server field by field.
- No recovery code, no escrow, no operator bypass. Two passkeys at signup.

## 2. Stored data never breaks

- Storage = append-only checksummed log on ordinary filesystem, state in memory. Append and fsync before reply. Compaction writes new file, then renames.
- Item revision = milliseconds, strictly increasing per user. Apps send back exact value; accept write only on exact match.
- Rotation replaces all items and all passkey key sets in one step, or nothing.

## 3. Only passkey, device secret or approval makes session

- One record per device. No session table. Token names user, device, epoch, expiry. Epoch bump clears devices and approvals.
- No password anywhere: no password grant, hint, KDF setting, TOTP. Device-approval login uses password grant's wire shape; its password field holds access code only.
- Adding, removing passkeys and rotation need passkey assertion under two minutes old. Approved device alone cannot.
- Request identity comes only from token verifier. Handlers never read user id from body or path.

## 4. Proof covers code that runs

- Core = one pure function `step(state, request, now, random)`. No clock, randomness or I/O inside. One writer.
- Executable core `ensures` equality with model. No `assume`, no `admit`.
- Trusted code (`external_body`, `assume_specification`) in named files only. Each entry = one line in proof doc saying what is believed.
- Theorem states wanted property in own words. Never reuse predicate that code checks: proves nothing. `check.sh` exists to catch this.
- New rule = new theorem plus broken variant in `check.sh`.

## 5. Official apps work unmodified

- Wire formats stay in shell, outside proof. App release changes shell, not core.
- V2 account encryption only. Oldest app version 2026.10.1.
- RP ID = exact vault hostname: extension derives it from server URL. Permanent; changing it locks every vault.
- App behaviour claims need run against real app. Reading app source is not evidence.

## 6. Least code, least trust

- Crypto = AWS-LC through `aws-lc-rs`, one module, nothing else calls it. MAC and hash = SHA-384 family.
- Perimeter (mTLS, Cloudflare) stays outside: never read client certificate, never trust it. Proofs hold without it.
- First check problem exists, then simplest design. Prefer deleting to adding. One implementation per concern. Abstraction only for second real use.
- Comments rare: only what code cannot say. Files small, single-purpose.
- Dependencies latest stable. Official actions pinned to `v{major}`. Other CI downloads pinned by version and SHA-256.
- No outbound requests. No organizations, Send, emergency access, SSO, icons, admin web page. Operator work = CLI on host.
- Account page (signup, passkeys, rotation) embedded in binary, uses Bitwarden's `sdk-internal` unmodified. SDK only there: server crates never depend on it.

## Licence

- Nuthatch = MIT: source, binary, image, `Cargo.toml`, image label.
- README caveat, one line, added with the page: "MIT licensed. The account page includes [Bitwarden's SDK](https://github.com/bitwarden/sdk-internal), which is GPL-3.0."

## Commands

```bash
VERUS=/path/to/verus model/check.sh   # version in .github/workflows/quality-gate.yml
```

## Layout

| Path | Holds |
|---|---|
| `model/core.rs` | State, requests, `step`, theorems |
| `model/check.sh` | Runs proofs, then broken variants that must fail |
| `icon/mark.svg` | Icon source; `favicon.svg` = mark on tile |
| `.github/workflows/quality-gate.yml` | Same check on every push and pull request; pins Verus |

## Commits and releases

Work on `main` of MooseAgent/Nuthatch; reaches BTreeMap/Nuthatch by PR. Quality Gate green before PR.

Conventional Commits. Imperative, capitalized subject, 70 characters max. Body wrapped at 72, says why. Small commits, each one checks. End every commit with:

```text
Co-authored-by: Joe Fang <25814618+MinecraftFuns@users.noreply.github.com>
Co-Authored-By: Claude <noreply@anthropic.com>
```

No tool, session or tracking links in commit messages.

Published release immutable: tag and assets frozen. Create draft, attach every asset, check, publish last. Mistake = new version.
