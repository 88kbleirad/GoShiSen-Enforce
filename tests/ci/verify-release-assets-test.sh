#!/usr/bin/env bash
# verify-release-assets-test.sh — behaviour of scripts/verify-release-assets.sh.
#
# The v0.2.10 publish audit found this script had no test at all (only a grep
# in tests/ci/release-run-test.sh), so any of its branches could be deleted
# without CI noticing. The fixture stages a complete signed release: two
# ELF-header fixtures (the architecture metadata consumed by file(1)), checksums.txt,
# provenance (scripts/sign-artifacts.sh) and an apk whose signature is
# answered by a stub APK_TOOL. Each case pins one exit code of the contract:
#
#   0  all assets verified        6  stale provenance (--commit)
#   2  usage / missing key /      7  arch mismatch
#      missing apk tool
#   3  missing signature          4  bad signature / apk UNTRUSTED / apk sha256
#   5  provenance mismatch        8  missing provenance
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERIFY="$ROOT/scripts/verify-release-assets.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

for tool in python3 file openssl jq sha256sum tar; do
  command -v "$tool" >/dev/null 2>&1 || fail "the $tool toolchain is required"
done

DIST="$TMP/dist"
mkdir -p "$DIST" "$TMP/amd64/goshisen-linux-amd64" "$TMP/arm64/goshisen-linux-arm64"
COMMIT="deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
TAG="v9.9.9-test"

# --- 1. the two release archives, with the layout verify-signatures inspects
#        (tar member goshisen-linux-<arch>/goshisen, ELF per arch).
# No daemon compilation or execution is needed for the architecture contract.
python3 - "$TMP" <<'PY'
import pathlib
import struct
import sys
for arch, machine in [('amd64', 62), ('arm64', 183)]:
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\0' * 9,
                         2, machine, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0)
    (pathlib.Path(sys.argv[1]) / arch / ('goshisen-linux-' + arch) / 'goshisen').write_bytes(header)
PY
tar -C "$TMP/amd64" -czf "$DIST/goshisen-linux-amd64.tar.gz" goshisen-linux-amd64
tar -C "$TMP/arm64" -czf "$DIST/goshisen-linux-arm64.tar.gz" goshisen-linux-arm64
( cd "$DIST" && sha256sum goshisen-linux-amd64.tar.gz goshisen-linux-arm64.tar.gz > checksums.txt )
printf '{}\n' > "$DIST/sbom.spdx.json"
printf 'apk fixture bytes\n' > "$DIST/goshisen-9.9.9-r1.apk"
APK_SHA="$(sha256sum "$DIST/goshisen-9.9.9-r1.apk" | awk '{print $1}')"

# --- 2. throwaway CLI key + signatures + provenance for every artifact.
openssl genpkey -algorithm ed25519 -out "$TMP/key.pem" 2>/dev/null || fail "genpkey failed"
openssl pkey -in "$TMP/key.pem" -pubout -out "$TMP/public_key.pem" 2>/dev/null || fail "pubout failed"
sign_dist() {
  bash "$ROOT/scripts/sign-artifacts.sh" --dist "$DIST" --key "$TMP/key.pem" \
    --public-key "$TMP/public_key.pem" --commit "$COMMIT" --tag "$TAG" \
    --builder verify-release-assets-test --toolchain fixture --sign >/dev/null
}
sign_dist || fail "sign-artifacts.sh failed"

# --- 3. stub apk-tools: this test pins the apk trust *decision*, not the
#        anchor fingerprint (apk-verify.sh parses apk's output).
mkdir -p "$TMP/bin"
cat > "$TMP/bin/apk" <<'STUB'
#!/usr/bin/env bash
apk="${@: -1}"
if [ "${APK_VERDICT:-OK}" = OK ]; then
  echo "$(basename "$apk"): OK"
else
  echo "$(basename "$apk"): UNTRUSTED signature"
fi
STUB
chmod +x "$TMP/bin/apk"

run() { # run <cli-key> [args...] -> exit code, output in $TMP/out
  local key="$1"; shift
  local rc=0
  APK_TOOL="$TMP/bin/apk" bash "$VERIFY" --dir "$DIST" --cli-key "$key" \
    --apk-anchor "$TMP/public_key.pem" "$@" >"$TMP/out" 2>&1 || rc=$?
  echo "$rc"
}
expect_rc() { # expect_rc <want> <label> [args...]
  local want="$1" label="$2"; shift 2
  local got; got="$(run "$TMP/public_key.pem" "$@")"
  [ "$got" = "$want" ] || { cat "$TMP/out" >&2; fail "$label: exit $got, want $want"; }
}

# --- 4. the happy path, with the commit and apk hash the release records.
happy="$(run "$TMP/public_key.pem" --commit "$COMMIT" --apk-sha256 "$APK_SHA")"
[ "$happy" = 0 ] || { cat "$TMP/out" >&2; fail "signed fixture release was rejected (rc=$happy)"; }
grep -q 'RELEASE-VERIFY-PASS' "$TMP/out" || fail "no RELEASE-VERIFY-PASS on the happy path"

# --- 5. the failing branches.
expect_rc 6 "stale provenance"      --commit 0000000000000000000000000000000000000000
expect_rc 4 "apk sha256 mismatch"   --apk-sha256 0000000000000000000000000000000000000000000000000000000000000000

rc=0
APK_TOOL="$TMP/bin/apk" APK_VERDICT=UNTRUSTED bash "$VERIFY" --dir "$DIST" \
  --cli-key "$TMP/public_key.pem" --apk-anchor "$TMP/public_key.pem" --apk-sha256 "$APK_SHA" \
  >"$TMP/out" 2>&1 || rc=$?
[ "$rc" = 4 ] || { cat "$TMP/out" >&2; fail "UNTRUSTED apk: exit $rc, want 4"; }

# a torn archive: the bytes no longer match the signature (the signature is
# checked before provenance, so this is exit 4, not 5).
cp "$DIST/goshisen-linux-amd64.tar.gz" "$TMP/amd64.tar.gz.ok"
printf 'tamper\n' >> "$DIST/goshisen-linux-amd64.tar.gz"
expect_rc 4 "tampered archive vs signature"
cp "$TMP/amd64.tar.gz.ok" "$DIST/goshisen-linux-amd64.tar.gz"

# a provenance that verifies but records another artifact's hash: the only way
# to reach the provenance-mismatch branch with an intact signature.
cp "$DIST/goshisen-linux-amd64.tar.gz.provenance.json" "$TMP/amd64.prov.ok"
cp "$DIST/goshisen-linux-amd64.tar.gz.provenance.json.sig" "$TMP/amd64.prov.sig.ok"
cp "$DIST/goshisen-linux-arm64.tar.gz.provenance.json" "$DIST/goshisen-linux-amd64.tar.gz.provenance.json"
cp "$DIST/goshisen-linux-arm64.tar.gz.provenance.json.sig" "$DIST/goshisen-linux-amd64.tar.gz.provenance.json.sig"
expect_rc 5 "provenance records another artifact's hash"
cp "$TMP/amd64.prov.ok" "$DIST/goshisen-linux-amd64.tar.gz.provenance.json"
cp "$TMP/amd64.prov.sig.ok" "$DIST/goshisen-linux-amd64.tar.gz.provenance.json.sig"

# a missing signature for one artifact.
mv "$DIST/sbom.spdx.json.sig" "$TMP/sbom.sig.ok"
expect_rc 3 "missing signature"
mv "$TMP/sbom.sig.ok" "$DIST/sbom.spdx.json.sig"

# a foreign CLI key: the release is signed by another identity.
openssl genpkey -algorithm ed25519 -out "$TMP/other.pem" 2>/dev/null
openssl pkey -in "$TMP/other.pem" -pubout -out "$TMP/other.pub.pem" 2>/dev/null
got="$(run "$TMP/other.pub.pem")"
[ "$got" = 4 ] || { cat "$TMP/out" >&2; fail "foreign CLI key: exit $got, want 4"; }

# checksums.txt disagreeing with the tarballs, re-signed so only the script's
# step 2 can reject it (the audit named this branch as untested).
cp "$DIST/checksums.txt" "$TMP/checksums.ok"
( cd "$DIST" && { printf '0000000000000000000000000000000000000000000000000000000000000000  goshisen-linux-amd64.tar.gz\n';
                  grep -v 'goshisen-linux-amd64' "$TMP/checksums.ok"; } > checksums.txt )
sign_dist || fail "re-signing the tampered checksums.txt failed"
got="$(run "$TMP/public_key.pem")"
[ "$got" != 0 ] || { cat "$TMP/out" >&2; fail "a checksums.txt mismatch was ACCEPTED"; }
grep -qE 'FAILED|failed|mismatch' "$TMP/out" || { cat "$TMP/out" >&2; fail "the checksums mismatch was not reported"; }
cp "$TMP/checksums.ok" "$DIST/checksums.txt"

# --- 6. arch mismatch: the amd64 archive carrying the arm64 binary.
cp "$DIST/goshisen-linux-amd64.tar.gz" "$TMP/amd64.ok"
tar -C "$TMP/arm64" -czf "$DIST/goshisen-linux-amd64.tar.gz" goshisen-linux-arm64
sign_dist || fail "re-signing the arch-mismatched archive failed"
expect_rc 7 "arch mismatch"
cp "$TMP/amd64.ok" "$DIST/goshisen-linux-amd64.tar.gz"
# Re-sign the restored archive so the later cases start from a consistent tree.
sign_dist || fail "re-signing the restored archive failed"

# --- 7. missing provenance.
mv "$DIST/sbom.spdx.json.provenance.json" "$TMP/sbom.prov.ok"
expect_rc 8 "missing provenance"
mv "$TMP/sbom.prov.ok" "$DIST/sbom.spdx.json.provenance.json"

# A full-release check cannot succeed after a required asset disappears.
for missing in goshisen-linux-amd64.tar.gz goshisen-linux-arm64.tar.gz checksums.txt sbom.spdx.json; do
  mv "$DIST/$missing" "$TMP/missing-asset"
  expect_rc 2 "missing required asset $missing"
  mv "$TMP/missing-asset" "$DIST/$missing"
done

# CLI-only releases remain supported, but an explicitly expected APK must exist.
mv "$DIST/goshisen-9.9.9-r1.apk" "$TMP/missing.apk"
expect_rc 0 "CLI-only release without an expected APK"
expect_rc 2 "missing explicitly expected APK" --apk-sha256 "$APK_SHA"
mv "$TMP/missing.apk" "$DIST/goshisen-9.9.9-r1.apk"

# There is one recorded APK digest; selecting an arbitrary first APK is unsafe.
cp "$DIST/goshisen-9.9.9-r1.apk" "$DIST/goshisen-9.9.9-r2.apk"
expect_rc 2 "ambiguous APK set" --apk-sha256 "$APK_SHA"
expect_rc 2 "ambiguous APK set without a digest"
rm "$DIST/goshisen-9.9.9-r2.apk"

# A missing apk tool is an environment error (2), never the apk-UNTRUSTED class
# (4), and it is reported before the CLI assets are staged and verified.
rc=0
APK_TOOL="$TMP/no-such-apk" bash "$VERIFY" --dir "$DIST" --cli-key "$TMP/public_key.pem" \
  --apk-anchor "$TMP/public_key.pem" --apk-sha256 "$APK_SHA" >"$TMP/out" 2>&1 || rc=$?
[ "$rc" = 2 ] || { cat "$TMP/out" >&2; fail "missing apk tool: exit $rc, want 2"; }
grep -q 'ERROR: apk tool not found' "$TMP/out" || { cat "$TMP/out" >&2; fail "the missing apk tool was not reported"; }
if grep -q 'RELEASE-VERIFY-PASS' "$TMP/out"; then cat "$TMP/out" >&2; fail "a missing apk tool passed the release"; fi

# A CLI-only release needs no apk tool at all.
mv "$DIST/goshisen-9.9.9-r1.apk" "$TMP/missing-tool.apk"
rc=0
APK_TOOL="$TMP/no-such-apk" bash "$VERIFY" --dir "$DIST" --cli-key "$TMP/public_key.pem" \
  --apk-anchor "$TMP/public_key.pem" >"$TMP/out" 2>&1 || rc=$?
[ "$rc" = 0 ] || { cat "$TMP/out" >&2; fail "CLI-only release required the apk tool (exit $rc)"; }
mv "$TMP/missing-tool.apk" "$DIST/goshisen-9.9.9-r1.apk"

echo "VERIFY-RELEASE-ASSETS-TEST-PASS"