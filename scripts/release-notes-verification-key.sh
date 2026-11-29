#!/usr/bin/env bash
# GoShiSen-Enforce — print the "Verification key" Markdown block for release
# notes.
#
# Why: every release ships the key it was signed with as `public_key.pem`, and
# a `.sig` that verifies against it proves only that *some* key signed the
# file. The user's remaining question is the key's identity, so the notes must
# print the fingerprint a user can recompute. This script is the single place
# that wording lives: the release workflow appends it to the draft body, and
# scripts/release-run.sh step 10 reuses it when the maintainer replaces the
# body with docs/release/<tag>-notes.md.
#
# Usage:
#   release-notes-verification-key.sh [PUB.pem]   # default keys/goshisen-release.pub.pem
#
# The fingerprint is the SHA-256 of the DER SubjectPublicKeyInfo (the value
# documented in docs/installation.md and pinned in
# tests/package/production_signing_test.go); the key ID is the first 16 hex
# characters of the raw public key, the same derivation that test uses.
#
# Exit codes:
#   0  block printed
#   2  openssl missing, key missing, or not a PEM public key
set -euo pipefail

PUB="${1:-keys/goshisen-release.pub.pem}"
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl not found" >&2; exit 2; }
[ -f "$PUB" ] || { echo "ERROR: public key $PUB missing" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if ! openssl pkey -pubin -in "$PUB" -outform DER >"$tmp/spki.der" 2>"$tmp/err"; then
  echo "ERROR: $PUB is not a PEM public key: $(cat "$tmp/err")" >&2
  exit 2
fi
FP="$(sha256sum "$tmp/spki.der" | cut -d' ' -f1)"
KEYID="$(tail -c 32 "$tmp/spki.der" | od -An -v -tx1 | tr -d ' \n' | cut -c1-16)"

cat <<EOF
## Verification key

The CLI archives were signed with \`public_key.pem\` (shipped with this release):

- fingerprint (SHA-256 of the DER SubjectPublicKeyInfo): \`$FP\`
- key ID (first 16 hex of the raw public key): \`$KEYID\`

Check it independently: \`openssl pkey -pubin -in public_key.pem -outform DER | sha256sum\`.
EOF