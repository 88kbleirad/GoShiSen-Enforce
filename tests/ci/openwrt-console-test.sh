#!/usr/bin/env bash
# openwrt-console-test.sh — regression tests for scripts/openwrt-console.py
# (issue #239).
#
# `--wait` used to read until the marker OR the deadline and then be thrown
# away: a guest that never printed the marker (wedged boot, wrong image,
# wrong port) was not an error — the helper printed the transcript, exited 0,
# and the caller proceeded against a console that was not ready. These tests
# drive the helper against a fake telnet console (no QEMU lab needed) and pin
# the exit codes: 0 when the wait marker appears, 4 when it does not (with the
# marker named on stderr), 1 for a missing --expect marker, 0 when it is
# present.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CONSOLE="$ROOT/scripts/openwrt-console.py"
TMP="$(mktemp -d)"
SRV_PID=""
trap 'rm -rf "$TMP"; [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -f "$CONSOLE" ] || fail "console helper missing: $CONSOLE"

# A one-connection fake serial console. It reports the ephemeral port it bound
# to (so the test never races on a fixed port) and then plays `mode`:
#   wait_ok        banner carrying the wait marker
#   wait_missing   banner without the marker, then EOF
#   expect_ok      answers the command with output carrying the marker
#   expect_missing answers the command without it
cat > "$TMP/server.py" <<'PY'
import socket
import sys

mode, port_file = sys.argv[1], sys.argv[2]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
with open(port_file, "w") as fh:
    fh.write(str(srv.getsockname()[1]))
conn, _ = srv.accept()
conn.settimeout(3.0)
if mode == "wait_missing":
    conn.sendall(b"OpenWrt booting...\r\n")
elif mode == "wait_ok":
    conn.sendall(b"OpenWrt booting...\r\nlogin: ")
else:
    try:
        conn.recv(4096)
    except OSError:
        pass
    if mode == "expect_ok":
        conn.sendall(b"table inet goshisen\r\nroot@OpenWrt:~# ")
    else:
        conn.sendall(b"no such table here\r\nroot@OpenWrt:~# ")
conn.close()
srv.close()
PY

start_server() { # start_server <mode>; sets PORT and SRV_PID
  local mode="$1" portfile="$TMP/port.$1" i=0
  rm -f "$portfile"
  python3 "$TMP/server.py" "$mode" "$portfile" &
  SRV_PID=$!
  while [ ! -s "$portfile" ]; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && fail "fake server ($mode) never reported a port"
    sleep 0.05
  done
  PORT="$(cat "$portfile")"
}

stop_server() {
  kill "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
}

run_console() { # run_console <port> <helper args...>; sets RC, OUT, ERR
  set +e
  OUT="$(python3 "$CONSOLE" --port "$1" "${@:2}" 2>"$TMP/stderr")"
  RC=$?
  set -e
  ERR="$(cat "$TMP/stderr")"
}

# 1) --wait marker present -> exit 0, marker in the transcript
start_server wait_ok
run_console "$PORT" --wait "login:" --timeout 5
stop_server
[ "$RC" -eq 0 ] || fail "wait marker present exited $RC, expected 0 (stderr: $ERR)"
case "$OUT" in
  *"login:"*) ;;
  *) fail "wait marker present: transcript did not carry the marker: $OUT" ;;
esac

# 2) --wait marker absent -> exit 4, marker named on stderr
start_server wait_missing
run_console "$PORT" --wait "login:" --timeout 3
stop_server
[ "$RC" -eq 4 ] || fail "wait marker absent exited $RC, expected 4 (stdout: $OUT)"
case "$ERR" in
  *"wait marker not seen: login:"*) ;;
  *) fail "wait marker absent: stderr did not name the missing marker: $ERR" ;;
esac

# 3) --expect marker absent -> exit 1 (unchanged contract)
start_server expect_missing
run_console "$PORT" --cmd "nft list ruleset" --expect "table inet goshisen" --timeout 3
stop_server
[ "$RC" -eq 1 ] || fail "missing --expect marker exited $RC, expected 1 (stderr: $ERR)"
case "$ERR" in
  *"missing expected markers"*) ;;
  *) fail "missing --expect marker: stderr did not report it: $ERR" ;;
esac

# 4) --expect marker present -> exit 0
start_server expect_ok
run_console "$PORT" --cmd "nft list ruleset" --expect "table inet goshisen" --timeout 3
stop_server
[ "$RC" -eq 0 ] || fail "present --expect marker exited $RC, expected 0 (stderr: $ERR)"

echo "ok: openwrt-console.py --wait/--expect exit codes"
