#!/usr/bin/env bash
# Exercise actual workflow release writers against a local CLI state double.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/dist"
cp "$ROOT/keys/goshisen-release.pub.pem" "$TMP/dist/public_key.pem"
ln -s "$ROOT/scripts" "$TMP/scripts"
python3 - "$ROOT/.github/workflows/release.yml" "$TMP" <<'PY'
import pathlib, sys, yaml
steps = yaml.safe_load(open(sys.argv[1]))['jobs']['sign']['steps']
for step in steps:
    body = step.get('run', '')
    if 'gh release upload' in body:
        pathlib.Path(sys.argv[2], 'upload.sh').write_text(body)
    if 'gh release edit' in body:
        pathlib.Path(sys.argv[2], 'body.sh').write_text(body)
PY
cat > "$TMP/bin/gh" <<'SH'
#!/usr/bin/env bash
case "$1 $2" in
  'release view')
    case "$*" in
      *--json\ isDraft*) printf '%s\n' "$DRAFT" ;;
      *--json\ body*) printf 'Fixture release body\n' ;;
      *) [ "$DRAFT" != missing ] ;;
    esac ;;
  'release upload'|'release edit'|'release create') printf '%s\n' "$*" >> "$WRITES" ;;
  *) exit 99 ;;
esac
SH
chmod +x "$TMP/bin/gh"
for step in upload body; do
  for draft in false true; do
    : > "$TMP/writes"
    rc=0
    (cd "$TMP" && PATH="$TMP/bin:$PATH" DRAFT="$draft" WRITES="$TMP/writes" \
      RELEASE_TAG=v9.9.9 RUNNER_TEMP="$TMP" bash -e "$TMP/$step.sh") > "$TMP/out" 2>&1 || rc=$?
    if [ "$draft" = false ]; then
      [ ! -s "$TMP/writes" ] || { cat "$TMP/writes" >&2; echo "FAIL: $step changed published release" >&2; exit 1; }
    else
      [ "$rc" = 0 ] && [ -s "$TMP/writes" ] || { cat "$TMP/out" >&2; echo "FAIL: $step did not update draft" >&2; exit 1; }
    fi
  done
done
: > "$TMP/writes"
(cd "$TMP" && PATH="$TMP/bin:$PATH" DRAFT=missing WRITES="$TMP/writes" RELEASE_TAG=v9.9.9 bash -e "$TMP/upload.sh")
grep -q 'release create .*--draft .*--verify-tag' "$TMP/writes" || { echo 'FAIL: new release is not staged as a verified-tag draft' >&2; exit 1; }
echo RELEASE-WORKFLOW-WRITES-TEST-PASS
