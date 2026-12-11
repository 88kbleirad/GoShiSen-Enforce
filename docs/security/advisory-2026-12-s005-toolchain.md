# Security Advisory (draft) — S-005 reopened: December 2026 Go stdlib advisories (shipped binary)

> **STATUS: DRAFT — not published, not merged.** The fix is on the branch
> `security/s005-govuln-remediation` (a separate PR from the Phase 3
> performance work). No GitHub security advisory has been or will be published
> without the maintainer's explicit approval, and no allowlist entry was added.

- **Finding:** S-005 reopened (originally issue #78, fixed in v0.2.6 by
  `packaging/go-toolchain.env`; see `docs/security/advisory-v0.2.5-go-toolchain.md`).
- **Date of analysis:** 2026-12-11.
- **Trigger:** the `apk-payload-govuln-gate (S-005)` and
  `cli-archive-govuln-gate (S-005)` jobs turned red on every pull request
  (first observed on PR #262, commit `c632ee2`), while `main` @ `aa392e3` had
  been green on 2026-12-10T19:11Z. The gate, not the diff, is what changed:
  the live vulnerability database now reports six findings that were not in it
  when `main` last ran.
- **Affected products:** every shipped artifact whose embedded toolchain is
  older than **go1.27.5** (1.27 line; **go1.26.12** on the 1.26 line, except
  GO-2026-7038, whose `encoding/json/v2` range is fixed only in 1.27.5), and —
  for the two module findings below — every artifact whose module graph
  contains `golang.org/x/net` **< v0.64.0**, i.e. every release from **v0.2.6**
  (2026-11-18) through **v0.3.1** (2026-12-08). The v0.3.1 apk payload
  (`61997849df6bc01738d1c5839f981b047aa11faae13426c756ced9b6cb674fd5`,
  7 893 152 bytes) embeds go1.27.4 with x/net v0.62.0; its CLI archives embed
  the same toolchain.
- **Fixed in:** this branch (go1.27.5 + `golang.org/x/net` v0.64.0). The next
  tagged release carries it; nothing was tagged or published here.
- **Severity: Low in the default configuration.** The daemon serves plaintext
  HTTP on loopback only (API `127.0.0.1:8080`, metrics `127.0.0.1:9090`), makes
  no outbound HTTP connections, parses no `multipart/form-data`, and has no
  reverse proxy. The four findings that are reachable from the daemon's own
  source are memory/CPU-amplification issues reachable from a local user (or,
  if the API listener is deliberately bound beyond loopback, from the network);
  none of them is an authentication or memory-safety bypass. Raised to Medium
  only for a deployment that binds the API beyond loopback.

## 1. The six findings

All six are **Go standard library** advisories published 2026-12-08, fixed in
**go1.27.5** (and **go1.26.12** on the 1.26 line). Two of them additionally
affect the `golang.org/x/net` module, fixed in **v0.64.0**.

| ID | CVE | Package(s) | Affected (1.27 line) | Fixed | x/net variant |
| --- | --- | --- | --- | --- | --- |
| GO-2026-7037 | CVE-2026-97048 | `mime/multipart`, `net/http`, `net/http/httputil` | 1.27.0-0 … <1.27.5 (also <1.26.12) | 1.27.5 / 1.26.12 | — |
| GO-2026-7038 | CVE-2026-97050 | `encoding/json` (and `encoding/json/v2`) | 1.27.0-0 … <1.27.5 | 1.27.5 | — |
| GO-2026-7039 | CVE-2026-97049 | `mime/multipart` | 1.27.0-0 … <1.27.5 (also <1.26.12) | 1.27.5 / 1.26.12 | — |
| GO-2026-7049 | CVE-2026-97053 | `net/http` (HTTPS-proxy HTTP/2 pooling) | 1.27.0-0 … <1.27.5 (also <1.26.12) | 1.27.5 / 1.26.12 | — |
| GO-2026-7051 | CVE-2026-97044 | `net/http`, `net/http/internal/httpcommon`, `net/http/internal/http2` | 1.27.0-0 … <1.27.5 (also <1.26.12) | 1.27.5 / 1.26.12 | `golang.org/x/net/idna` < v0.64.0 |
| GO-2026-7052 | CVE-2026-97047 | `net/http`, `net/http/httputil`, `net/http/internal/http2` | 1.27.0-0 … <1.27.5 (also <1.26.12) | 1.27.5 / 1.26.12 | `golang.org/x/net/http2` < v0.64.0 |

Advisory records (fetched 2026-12-11 from `https://vuln.go.dev/ID/<id>.json`):
`evidence/s005-govuln-2026-12/gate-A-1.27.4-xnet0.62.0.txt` (the IDs the gate
reports) and the per-finding ranges above, which come from those records.

## 2. Source mode vs binary mode — what is actually reachable

The S-005 gate runs govulncheck in **binary mode** on the shipped artifact.
Source mode (`govulncheck ./...`) attributes a finding to a concrete call path;
binary mode reports a finding when the vulnerable symbols are present and
reachable in the linked binary. The two disagree here, and the disagreement is
the reason the gate is deliberately stricter than source mode:

| ID | Source mode (daemon code) | Binary mode (shipped payload) |
| --- | --- | --- |
| GO-2026-7037 | no call path (no multipart parsing in `internal/` or `cmd/`) | reported |
| GO-2026-7038 | reachable: `internal/store`, `internal/api` JSON encode/decode | reported |
| GO-2026-7039 | no call path | reported |
| GO-2026-7049 | only via the test-only probe (`tests/integration/probe`) | reported |
| GO-2026-7051 | reachable via the `net/http` server path (`http.Server.Serve`, `internal/app/app.go:826`, `internal/api/server.go:242`) and `net/http`'s bundled HTTP/2 code reached from the metrics/API handlers | reported |
| GO-2026-7052 | `net/http`/`http2` plumbing symbols, no `httputil.ReverseProxy` in the daemon | reported |

Evidence: `evidence/s005-govuln-2026-12/govulncheck-source-mode-A-before.txt`
(the full trace list; source mode attributes 4 findings and says of the other 2
"your code doesn't appear to call these"), and the daemon-side API sweep for
this analysis:

```
$ for pat in ParseMultipartForm FormValue FormFile MultipartReader multipart \
             httputil ReverseProxy http.Client ParseForm; do
    rg -c --no-heading -g '!**/*_test.go' -g '!tests/**' "$pat" internal/ cmd/
  done
# every pattern: 0 occurrences; http.Server: 3
```

Interpretation: 7037/7039 (multipart) and 7049 (proxy client) have no daemon
call path, but the code is linked into the binary, and govulncheck's binary
mode is the gate that the *shipped artifact* must pass — a symbol that is
present and reachable through an interface, reflection or a future code change
is not something this project accepts on an assumption. The two findings with a
real daemon call path are 7038 (JSON) and 7051 (`net/http` server, including
HTTP/2 handling in the API/metrics listeners).

## 3. Remediation (verified)

Two changes, both required:

1. **Toolchain go1.27.5** — `go.mod` `toolchain go1.27.5`,
   `packaging/go-toolchain.env` (`MIN_GO_VERSION`, the pinned apk-build
   tarball + both sha256s), every `go-version:` pin in
   `.github/workflows/{ci,release,apk-sign,security-weekly}.yml`, the
   `golang:1.27.5` digest in `deployments/docker/Dockerfile`, and the docs that
   state the current pin.
2. **`golang.org/x/net` v0.64.0** (`go.mod`/`go.sum`; it also requires
   `golang.org/x/sys` v0.50.0, taken by `go get`).

Four-way verification on this host (payload built exactly as the apk gate
builds it: `-trimpath -buildvcs=false -ldflags "-s -w"`, then the real gate):

| Build | toolchain | x/net | gate |
| --- | --- | --- | --- |
| A (pre-fix) | go1.27.4 | v0.62.0 | **FAIL** — 6 findings: 7037, 7038, 7039, 7049, 7051, 7052 |
| B | go1.27.4 | v0.64.0 | **FAIL** — same 6 (stdlib copies are still vulnerable) |
| C | go1.27.5 | v0.62.0 | **FAIL** — 2 findings: 7051, 7052 (the x/net copies) |
| D (fix) | go1.27.5 | v0.64.0 | **PASS** — `S-005-APK-PAYLOAD-GOVULN-GATE-PASS` |

Evidence: `evidence/s005-govuln-2026-12/gate-{A,B,C,D}-*.txt`. Source mode
after the fix: `No vulnerabilities found.`
(`govulncheck-source-mode-D-after.txt`).

**Minimum verified fixed versions: go1.27.5 (1.27 line), go1.26.12 (1.26 line;
not sufficient for GO-2026-7038's `encoding/json/v2` range), `golang.org/x/net`
v0.64.0.** The allowlist
(`packaging/govulncheck-allowlist.txt`) was **not** modified — it stays empty,
and no finding was accepted.

## 4. Compatibility and packaging impact

- **No production code, API or configuration change.** The diff is version
  pins, one dependency bump, comments, and this document.
- **`go.mod`**: `toolchain go1.27.5` + x/net v0.64.0 + x/sys v0.50.0. The `go`
  directive stays `1.26.0`, so a 1.26-line toolchain is still accepted
  (≥1.26.12 is the fixed one); CI and release builds run with
  `GOTOOLCHAIN=local` against the pinned 1.27.5, so the `toolchain` line cannot
  silently select anything else.
- **OpenWrt apk payload**: the pinned toolchain tarball moves to
  `go1.27.5.linux-amd64.tar.gz` (sha256 `174b28ea…f91`, 70 771 336 bytes;
  extracted `bin/go` `309fc423…c9`, 17 304 290 bytes — both verified against
  `go.dev/dl/?mode=json&include=all`, see
  `evidence/s005-govuln-2026-12/toolchain-hashes.txt`). The SDK's `golang/host`
  feed version is untouched; the payload bytes change, so the apk/payload
  sha256s in the next release's notes and the A/B build manifest are new
  values — the PKG_VERSION / pin-commit mechanism is unaffected.
- **Docker image**: `golang:1.27.5@sha256:136941523eae…a0cd` (index digest,
  resolved 2026-12-11). Base and ABI verified unchanged: Debian 13 (trixie),
  glibc 2.41, so the `gcr.io/distroless/base-debian13` runtime stage still
  satisfies the statically-built `nft`
  (`evidence/s005-govuln-2026-12/docker-base-1.27.5.txt`). The previously
  pinned 1.27.4 digest still resolves; the mutable `golang:1.27.4` tag now
  points elsewhere (`6c84d962…`), which is why the pin is by digest.
- **CI**: `ci.yml`, `release.yml`, `apk-sign.yml` and `security-weekly.yml` all
  install 1.27.5. `security-weekly.yml`'s scanner pins are unchanged and were
  re-run under 1.27.5: govulncheck v1.9.0 → `No vulnerabilities found`,
  gosec v2.30.0 → exits 0
  (`evidence/s005-govuln-2026-12/security-weekly-scanners.txt`).
- **Not changed on purpose**: historical documents that record which toolchain
  a past release used (`docs/release/v0.2.*-notes.md`, `v0.3.*-notes.md`, the
  scope proposals, `docs/security-assessment-20261117.md`,
  `advisory-v0.2.5-go-toolchain.md`, the `docs/CHANGELOG.md` history) and
  `scripts/sdk-build-v026.sh` (the v0.2.6-era SDK recipe).
- **Release-time work implied** (not done here): after the next build, refresh
  the payload sha256 in the release notes, and re-run the S-005 gates on the
  new assets.

## 5. Verification commands

```bash
export PATH="$(go env GOPATH)/bin:$PATH"
go version                                     # go1.27.5
govulncheck ./...                              # No vulnerabilities found.
go test ./tests/package/ -count=1              # S-005 Go twin: ok
bash tests/ci/check-apk-payload-govuln-test.sh # S-005-APK-PAYLOAD-GOVULN-GATE-GUARD-PASS
bash tests/ci/check-cli-archive-govuln-test.sh # S-005-CLI-ARCHIVE-GOVULN-GATE-GUARD-PASS
bash tests/ci/check-apk-payload-go-test.sh
bash tests/ci/apk-build-manifest-test.sh
make check                                     # green except internal/hook on a kernel without NFQUEUE
```

Recorded outputs: `evidence/s005-govuln-2026-12/` (`ci-fixtures-after.txt`,
`tests-package-before-after.txt`, `make-check.txt`).

## 6. Limit of this analysis

- Reachability is judged from govulncheck's call-graph traces plus a source
  sweep, not from an exploit against a running daemon. No proof-of-concept was
  built.
- The binary-mode result depends on the live vulnerability database; a new
  advisory can turn the gate red again without any repository change (which is
  exactly what re-opened S-005). The gate is fail-closed by design and the
  weekly `security-weekly.yml` job is the standing detector.
- Artifacts built before this branch remain affected until the next release is
  built from it.
