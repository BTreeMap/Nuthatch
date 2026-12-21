#!/usr/bin/env bash
# Checks the proofs, then removes one rule at a time; each variant must fail.
#   VERUS  verus binary (default: verus on PATH)
set -euo pipefail
cd "$(dirname "$0")"
verus=${VERUS:-verus}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
bad=0

out=$("$verus" --triggers-mode silent core.rs 2>&1) || { echo "$out"; exit 1; }
echo "ok    proofs: $(grep -o '[0-9]* verified, 0 errors' <<<"$out")"

without() { # name, rule, replacement
    local src; src=$(<core.rs)
    [[ $src == *"$2"* ]] || { echo "STALE $1: rule not found in core.rs"; bad=1; return; }
    printf '%s\n' "${src/"$2"/"$3"}" >"$work/v.rs"
    out=$("$verus" --triggers-mode silent "$work/v.rs" 2>&1) || true
    # a proof must fail; a variant that does not compile shows nothing
    if grep -qE 'verified, [1-9][0-9]* errors' <<<"$out"; then echo "ok    without $1"; else echo "FAIL  without $1"; bad=1; fi
}

without "single-use passkey response" ' && u.passkeys[a.cred].used < a.issued' ''
without "passkey match"               ' && u.passkeys[a.cred].pk == a.pk' ''
without "approval"                    ' && u.asks[rq].key is Some && now' ' && now'
without "access code"                 ' && u.asks[rq].code == code' ''
without "single-use approval"         'asks: u.asks.remove(rq), ..u' '..u'
without "recent passkey to add one"   'if fresh(c, now) && !u.passkeys' 'if !u.passkeys'
without "last passkey rule"           ' && u.passkeys.dom().remove(cred) != Set::<Cred>::empty()' ''
without "epoch check"                 'c.epoch == u.epoch && now' 'now'
without "epoch bump on removal"       'u.passkeys.remove(cred), epoch: u.epoch + 1' 'u.passkeys.remove(cred), epoch: u.epoch'
without "revision check"              'if cur != base' 'if false'
without "complete rotation"           ' || wrapped.dom() != u.passkeys.dom()' ''
exit $bad
