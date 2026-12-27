#!/usr/bin/env bash
# Proves core, then takes one rule at a time out of model: each variant must fail.
# Needs verus, cargo-verus on PATH (version in .github/workflows/checks.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
src=crates/core/src
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
bad=0
# unset: cargo takes it for changed, checks all of vstd again on every run
export VERUS_Z3_PATH=${VERUS_Z3_PATH:-$(dirname "$(readlink -f "$(command -v verus)")")/z3}

touch $src/lib.rs # else cargo skips core that it checked before
cargo verus focus -p nuthatch-core --locked -- --triggers-mode silent 2>&1 | tee "$work/log" | grep '^error' || true
grep -o 'verification results.*, 0 errors' "$work/log" || { tail -40 "$work/log"; exit 1; }

# what proofs take on trust is in two files
if grep -nE 'external_body|assume|admit\(' $src/*.rs | grep -vE "^$src/(crypto|stdlib).rs"; then
    echo "FAIL  trusted code outside crypto.rs and stdlib.rs"; bad=1
fi

# model and theorems alone
printf 'pub mod model;\nmod theorems;\n' >"$work/lib.rs"
cp $src/theorems.rs "$work"
theorems() { verus --crate-type=lib --triggers-mode silent "$work/lib.rs" 2>&1; }

without() { # name, rule, replacement
    local model; model=$(<$src/model.rs)
    [[ $model == *"$2"* ]] || { echo "STALE $1: rule not in model.rs"; bad=1; return; }
    printf '%s\n' "${model/"$2"/"$3"}" >"$work/model.rs"
    out=$(theorems) || true
    # variant that does not compile shows nothing
    if grep -qE 'verified, [1-9][0-9]* errors' <<<"$out"; then
        echo "ok    without $1: $(grep -oE 'theorems.rs:[0-9]+' <<<"$out" | sed 's/.*://' | sort -un | while read -r n; do
            head -n "$n" $src/theorems.rs | grep -oE '^proof fn [a-z_]+' | tail -1 | cut -c10-; done | sort -u | paste -sd' ')"
    else
        echo "FAIL  without $1"; bad=1
    fi
}

cp $src/model.rs "$work"
theorems | grep -q ', 0 errors' || { echo "FAIL  model alone"; exit 1; }

without "single-use passkey response"  $'    &&& u.passkeys[by.cred].used < by.issued\n' ''
without "passkey match"                $'    &&& u.passkeys[by.cred].public == by.public\n' ''
without "passkey response lifetime"    $'    &&& now <= by.issued + ANSWER_LIFE\n' ''
without "approval"                     $'    &&& u.asks[rq].key is Some\n' ''
without "access code"                  $'    &&& u.asks[rq].code == code\n' ''
without "single-use approval"          'asks: u.asks.remove(rq), ..u }' '..u }'
without "refresh secret"               $' || u.devices[dev].secret()\n                        != secret' ''
without "page session only from page"  'else if by.page {' 'else if true {'
without "end of a session"             'now < c.exp && ' ''
without "length of a page session"     'PAGE_LIFE: u64 = 900_000' 'PAGE_LIFE: u64 = 3_600_000'
without "page only for passkeys"       'c.client is Page && now' 'c.client is App || now'
without "recent passkey to add one"    'if fresh(c, now) && !u.passkeys' 'if !u.passkeys'
without "recent passkey to rotate"     'if !fresh(c, now)' 'if false'
without "last passkey rule"            ' && u.passkeys.dom().len() > 1' ''
without "epoch check"                  'c.epoch == u.epoch && now' 'now'
without "device check"                 'Client::App { dev } => u.devices.contains_key(dev) && u.devices[dev] is Live' 'Client::App { dev } => true'
without "end of an app's session"      'contains_key(dev) && u.devices[dev] is Live' 'contains_key(dev)'
without "end of its renewals"          'if u.devices[dev] is Live {' 'if true {'
without "record of a sign-out"         'Some(User { devices: u.devices.insert(dev, u.devices[dev].ended()), ..u })' \
    'Some(User { devices: u.devices.remove(dev), ..u })'
without "record of a rotation"         'devices: u.devices.map_values(|s: Session| s.ended())' 'devices: Map::empty()'
without "doubt about unknown sessions" $'!= secret {\n                        deny' $'!= secret {\n                        (Change::Keep, Resp::Ended)'
without "removal that ends no session" 'Delta::RemovePasskey { cred } => Some(User { passkeys: u.passkeys.remove(cred), ..u })' \
    'Delta::RemovePasskey { cred } => Some(ended(User { passkeys: u.passkeys.remove(cred), ..u }))'
without "epoch step"                   '(u.epoch + 1) as u64' 'u.epoch'
without "revision check"               'if !current {' 'if false {'
without "same answer to same change"   'let again = old && ' 'let again = false && '
without "same bytes for same change"   '(base is None || u.items[id].blob == blob)' 'true'
without "a new second for a new version" 'let t = if old { beyond(u.items[id].rev, t) } else { t };' ''
without "a new second on rotation"     'let t = beyond(u.rev, t);' ''
without "rising revisions"             'if now > u.rev { now }' 'if true { now }'
without "complete rotation"            $'    &&& wrapped.dom() == u.passkeys.dom()\n' ''
without "invitation"                   'None => match r {
                Req::Join { until, profile, keys, cred, passkey, .. } => if now < until' 'None => match r {
                Req::Join { until, profile, keys, cred, passkey, .. } => if true'
without "limit on asks"                ' || !room(u.asks, now)' ''

# same for rows and saves, on copy of source. Checks only function whose proof must fail.
cp -r Cargo.toml Cargo.lock crates "$work"
stored() { # name, function, rule, replacement
    local engine; engine=$(<$src/engine.rs)
    [[ $engine == *"$3"* ]] || { echo "STALE $1: rule not in engine.rs"; bad=1; return; }
    printf '%s\n' "${engine/"$3"/"$4"}" >"$work/$src/engine.rs"
    out=$(cd "$work" && CARGO_TARGET_DIR="$root/target/variants" cargo verus focus -p nuthatch-core --locked -- \
        --triggers-mode silent --verify-only-module engine --verify-function "*$2" 2>&1) || true
    if grep -qE 'verified, [1-9][0-9]* errors' <<<"$out"; then
        echo "ok    without $1"
    else
        echo "FAIL  without $1"; bad=1
    fi
}

stored "the end of a session in a fold" put_devices 'if session.device().is_none() {' 'if false {'
stored "the search for missing rows"   open_rows 'version > last && version - last == 1' 'version > last'
stored "the mark of a first row"       open_rows 'authentic(uid, version, i == 0,' 'authentic(uid, version, true,'
stored "the account in the checksum"   open_rows 'authentic(uid, version, i == 0,' 'authentic(0, version, i == 0,'
stored "the place of a folded row"     fold_rows 'enclose(uid, rows[rows.len() - 1].0, true,' 'enclose(uid, rows[0].0, true,'
stored "the wait for a row on its way" waits     'a.version == log.version && log.out' 'false'
stored "the wait for unsaved changes"  shown     '{ log.version } else { log.version + 1 }' '{ log.version } else { log.version }'
stored "doubt after a lost session"    lose      'Some(log) if self.unsaved.has(uid)' 'Some(log) if log.out'
stored "the way the newest row begins" settle    'version == self.version && tip == self.tip.as_slice()' 'version == self.version'
stored "a verdict that admits doubt"   settle    'saved: self.version - 1, lost: next' 'saved: self.version, lost: next'
exit $bad
