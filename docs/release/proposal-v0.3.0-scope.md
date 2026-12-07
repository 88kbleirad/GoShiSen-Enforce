# Proposal — v0.3.0 scope (after v0.2.11)

**Status: scope decided and the prep commits landed on `main`; release not
cut.** Base: `main` at `8f30904a89f20252e0266167a2ec7a91ece11ca6` (2026-12-06).
The v0.2.11 tag is `8b744fa0b0800a8096ef1d3f78af459b372dd0c1` (tag object
`2065622911d4bde35d7857f1cb4aec2781642dc1`); **16 commits** have landed since,
all through merged PRs. Toolchain unchanged: **go1.27.4**
(`packaging/go-toolchain.env`).

CI on the base: `main` run
[47606265336](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/47606265336)
= **success** (21 jobs, including the privileged `integration (real netns lab)`,
`openwrt e2e` and `openwrt e2e v6 stateful`); PR checks 42/42 on the last
commit merged (#230).

**Prep record (2026-12-07).** Two commits landed on `main` after the base, both
42/42 checks green as PRs:

| PR | merge commit | merged (UTC) | content |
| --- | --- | --- | --- |
| #231 | `bdf27bf37b8f1c8e5bc8883190688993306617ec` | 2026-12-07T05:42:58Z | `openwrt/Makefile`: `PKG_VERSION:=0.3.0`, `PKG_RELEASE:=1` (pre-tag bump) |
| #232 | `666e7fa13bf811047a80158336ed41403681a658` | 2026-12-07T05:43:21Z | this file + `docs/release/v0.3.0-notes.md` |

Step 1 of `scripts/release-run.sh --execute` then ran on `main` `666e7fa` and
passed (`PASS: pre-tag pin/version agreement gate passed (tag v0.3.0)`); the
run halted at step 2, the tag, with exit 5 as designed. Evidence:
`~/release-evidence/v0.3.0-20261207T054507Z/run.md` (step-1 output sha256
`9b5c11852c3d3cf9afb5a7221a7e155aad1e681ca447d643357a557b816ba7b8`). CI on
`666e7fa` is run
[47758396658](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/47758396658):
**success**, 21/21 jobs.

**Pre-tag build rehearsal (2026-12-07).** CI on the tag candidate `1e3c75d` is
run
[47760300586](https://github.com/88kbleirad/GoShiSen-Enforce/actions/runs/47760300586)
= **success, 21/21 jobs** (including the privileged `integration (real netns
lab)` and both QEMU e2e jobs). A *test* build of the committed
recipe at the tag candidate (`1e3c75d`, clean tree) was run before the tag
exists, to prove the `PKG_VERSION` bump did not break the SDK build path:
`scripts/build-apk-release.sh --commit 1e3c75d… --pkg-release 99 --label dry`
in the digest-pinned SDK (`a17d6436…`) with the pinned `go1.27.4` root.
PASS in ~8 min: apk `7c8c7065…` (3,289,955 B), payload `b1b2f7cb…`
(`--version` → `goshisen 0.3.0`, static, buildinfo go1.27.4), unsigned
(`UNTRUSTED signature`, as required), `APK-BUILD-MANIFEST-CHECK-PASS`,
`S-005-APK-PAYLOAD-GO-GATE-PASS`. Evidence:
`~/release-evidence/v0.3.0-pretag-build-dryrun-20261207/` (`REPORT.md`,
`SHA256SUMS`, manifest, artifacts, container logs). This is **not** release
evidence: the payload comes from the unchanged v0.2.11 source pin, and the
release's own A/B build is still step 5.

**Version: `v0.3.0`, not `v0.2.12`.** Four operator-visible behaviour changes,
one of them a refusal that breaks a working deployment (§ *Breaking /
upgrade items*), make this a minor bump under semver 0.y.z.

## What is IN v0.3.0 (decided)

Seven audited fixes plus release-process, packaging and docs work. **The
enforcement path changes in this release** (`internal/packet`,
`internal/policy`, `internal/hook`) — unlike v0.2.11, which it did not.

| PR | commit | change | operator-visible behaviour |
| --- | --- | --- | --- |
| #222 | `72309d8` | `internal/api/server.go`: refuse a non-loopback `Host` header on a loopback listener (`403 forbidden_host`); accepts `localhost.` and `[::1]` spellings | A DNS-rebinding page can no longer read the unauthenticated GET endpoints through a loopback-bound API. **Breaking** for deployments that address the API by a foreign name — see *Breaking / upgrade items* 1. |
| #223 | `b75442e` | `internal/metrics/metrics.go`: `ObservePacket` incremented every bucket ≥ the observation and `WritePrometheus` accumulated them again, so exported buckets grew quadratically and the last finite bucket exceeded `+Inf` (contract violation for `histogram_quantile`) | `goshisen_packet_verdict_latency_seconds` values change — previously **inflated**. No name or label changed. See *Breaking / upgrade items* 5. |
| #224 | `56853c0` | `internal/config/config.go`, `internal/store/store.go`: `policy_file` expands `~` once so the checked and opened paths agree; `~` that cannot be resolved is now a validation error; `api_port`/`metrics_port` supplied through a YAML `<<` merge key now set their presence flag (including an explicit `0`); the policy store's temp file is unique (`os.CreateTemp`) instead of a fixed `<name>.tmp` with `O_EXCL` | Two behaviour changes and two fixes — items 2 and 3 below. Valid configs load identically. |
| #225 | `254402d` | `internal/policy/engine.go`, `internal/app/logaudit.go`: `King.Simulate` uses the read-only path (no longer records accepted connections); `Verdict.Log` is carried and a rule with `log: true` emits one `INFO` line per matched **flow** through a bounded table | `log: true` now produces log lines (it produced none); bounded at 4096 flows/5 min per rule (~13.7 lines/s). See item 4. |
| #226 | `acb4f62` | `internal/packet/capture.go`: `evaluate`'s results are named, so recovering from a panic sends the **panicking packet's own** DROP instead of a verdict for packet id 0; the library refuses queue 65535 (IPv6 uses `queue+1`, which wrapped to 0) | A malformed packet no longer stalls its queue slot until a rebind, and no unrelated id-0 entry is dropped in its place. `config.validate` already refused queue 65535; the library now agrees. |
| #228 | `d83e3f2` | `internal/hook/hook.go`: `Cleanup()` no longer discards `nft delete table` failures (it lists the table first; absent = idempotent no-op); `internal/api/server.go`: a store failure returns a generic detail and logs the real error; `internal/packet/capture.go`: a receive failure is counted in a new `ReceiveErrors` counter (reported in the shutdown log) instead of `SendErrors`; goroutine-leak test for `Run` (issue #205) | `goshisen hook cleanup` can now **fail loudly** with nft's output (item 6); GET clients no longer see policy-store filesystem paths in an error body; the shutdown log reports `receive_errors` separately. No new Prometheus metric name. |
| #230 | `8f30904` | `internal/packet/capture.go`: verdict packets are read during the config ACK; the receive loop is bounded; transient receive errors neither sleep nor count toward the restart limit; the transient-error drain sleeps briefly after 256 | Recovery no longer stalls when the kernel queues verdict packets while the daemon is re-configuring. Re-cut of #220 (see *History*). |

Release-process / packaging / docs / lab tooling (no runtime change):
#211 `0a3ac53` (placeholder gate), #212 `f9b965e` (v0.2.11 post-tag pin),
#213 `a2bc417` (disk watchdog really stops the apk build), #214 `2adf06a`,
#215 `16a0406` (harness cross-checks the staged upgrade payload), #216
`86e06ec`, #227 `f519891` (v0.2.11 notes true after publication), #217
`7ee284e` (`apk-verify`/`verify-release-assets`/`govuln-verdict` fail closed),
#218 `78125e1` (step-10 verdict bound to the archived harness and the run's
inputs; printed release actions guarded).

Runtime `.go` files touched since v0.2.11: `internal/api/server.go`,
`internal/app/app.go`, `internal/app/logaudit.go` (new),
`internal/config/config.go`, `internal/hook/hook.go`,
`internal/metrics/metrics.go`, `internal/packet/capture.go`,
`internal/policy/engine.go`, `internal/store/store.go`.

No config key was added, removed, renamed or re-defaulted; the `api_port` /
`metrics_port` struct fields in the `#224` probe are an internal decode probe,
not a new key.

## Breaking / upgrade items (what the notes and the guide must say)

1. **Loopback `Host` guard (#222).** With the default loopback bind, a request
   whose `Host` is not a loopback name gets `403 forbidden_host`. A reverse
   proxy (or LuCI proxy) that preserves the client's `Host` must rewrite it
   (`proxy_set_header Host 127.0.0.1`); an SSH tunnel addressed by hostname
   must use `http://localhost:8080` / `http://127.0.0.1:8080`. Binding the API
   to a non-loopback address (with `allow_non_loopback_api_host`) is exempt.
2. **`policy_file` with an unresolvable `~` is a startup error (#224).** With
   `HOME` unset or empty (or the unsupported `~user/...` form) the daemon now
   refuses to start, naming the option, instead of opening a literal path that
   failed at the first read. Use an absolute path.
3. **Ports set through a YAML merge key are now honoured (#224).** A
   `<<`-merged `api_port`/`metrics_port` — including an explicit `0` meant to
   disable a listener — was silently ignored and the default 8080/9090 was
   used; the merged value now applies. Check any config that relies on merge
   keys for the ports.
4. **`log: true` produces log volume (#225).** One `INFO` line per matched
   flow, bounded at 4096 flows per rule with a 5-minute expiry (~13.7 lines/s
   sustained per rule); under a flood of new flows the audit is a sample, not a
   complete record. Raise `log_level` above `info` to suppress.
5. **Verdict-latency metric values change (#223).** The histogram was exported
   inflated (quadratic buckets, last finite bucket above `+Inf`); dashboards
   and alerts on the latency percentiles will shift. Names and labels are
   unchanged.
6. **`goshisen hook cleanup` reports failures (#228).** A real
   `nft delete table` failure is surfaced with nft's output and a non-zero
   exit; the `apk del` prerm path still ignores the status by design.

## Gates (gate 1 closed 2026-12-07; the rest have not run for v0.3.0)

1. **Pre-tag version bump PR (#231) — closed 2026-12-07.** Merged as
   `bdf27bf`; `main` now carries `PKG_VERSION:=0.3.0` /
   `PKG_SOURCE_VERSION:=8b744fa…` (the v0.2.11 pin, set by #212) and
   `PKG_RELEASE:=1`. `scripts/release-pretag-check.sh --tag v0.3.0` (release-run
   step 1) **passes** on `666e7fa`; the next F-01 run is step 2's, pinned to the
   commit that is tagged.
2. **`scripts/release-run.sh --tag v0.3.0 --dry-run`** — 12 steps, printed
   clean (verified 2026-12-07 on `666e7fa`, rc 0, mutates nothing). [`docs/release/release-run.md`](release-run.md)
3. **Step 1 (agent) — closed 2026-12-07:** F-01 pre-tag gate exited 0 on
   `666e7fa`, and the run then halted at step 2 (exit 5) as designed.
   **Step 2 (maintainer):** annotated tag + push, with the F-01 gate pinned to
   the tagged commit.
4. **Step 3:** release workflow `validate → build → sign`, draft release from
   the tag (`--draft`; never auto-publishes).
5. **Step 4:** post-tag pin PR (`openwrt/Makefile` only) — `PKG_SOURCE_VERSION`
   = the v0.3.0 tag commit + derived `PKG_MIRROR_HASH`. The hash **must** be
   derived at that commit: it is version-entangled, because the SDK tars the
   source under `PKG_SOURCE_SUBDIR=$(PKG_NAME)-$(PKG_VERSION)`. The pre-tag
   rehearsal measured the effect on the same source pin (`8b744fa…`):
   `goshisen-0.2.11.tar.zst` = 601,951 B `9e3058b0…` (the value on `main` now),
   `goshisen-0.3.0.tar.zst` = 602,005 B `ea2afd56…`. So `9e3058b0…` can never be
   reused for a 0.3.0 build; the zero-hash two-pass derives the right one in
   ~2 min. The PR should also restate the `PKG_MIRROR_HASH` comment, which still
   documents the 0.2.11 tarball name and size (comments are excluded from
   `check-apk-build-manifest.sh`'s normalized comparison).
6. **Step 5:** apk build A/B from the **pin commit** (`check-apk-build-pin.sh`
   refuses the tag commit), ~1.7 GB scratch, 10-30 min per build.
7. **Step 6:** `check-apk-build-manifest.sh` A/B equality +
   `release-pin-gate.sh` (with `GATE_S005_CHECKS=1`): payload Go version and
   `govulncheck -mode=binary`.
8. **Step 7 + step 10 — the release-blocking lab gates.** The enforcement path
   changed, so both smoke runs are mandatory: unsigned VM smoke (pristine
   no-daemon image) and the **signed-apk upgrade smoke with a step-10 verdict**
   (`scripts/release-verdict.sh check`), which step 11 requires before it will
   publish. Run under `sudo` (the harness needs root): passwordless `sudo` is
   available in this sandbox and the QEMU lab ran here for v0.2.11
   (`~/release-evidence/v0.2.11-step7-lab/`). There is no `/dev/kvm`, so QEMU
   runs TCG — slow, but the prior smokes completed.
9. **Checklist §2 privileged suite** (`scripts/lab.sh up` + `sudo make
   integration`, zero mandatory skips) and §3 security checks, on the release
   commit. §2 **cannot run in this sandbox**: the inner kernel is built with
   `# CONFIG_NETFILTER_NETLINK_QUEUE is not set` and has no `/lib/modules`, so
   the netns NFQUEUE probe fails (`modprobe` FATAL; `queue` rule → ENOENT) even
   as root. The CI `integration (real netns lab, privileged)` job on the tagged
   commit is therefore the only §2 evidence; §3 is static and unaffected.
10. **Steps 8-9:** unsigned apk into the draft; production `apk-sign.yml`
    dispatch (needs the `signing` environment approval).
11. **Step 11-12:** publish flip (refuses without a step-10 verdict for this
    tag) and the post-publish sweep.
12. **CI already covering the base:** `build, vet, test`, both govuln gates,
    `apk-payload-go-gate`, `apk-build-manifest-gate`, `verify-release-assets
    exit codes`, `apk-verify negative exit codes`, `harness verdict writer`,
    `release-run`, `release-tag-guard`, `release-pretag-gate`,
    `release-workflow-guard`, `check-backup-key`, `sign + verify release
    artifacts (test key, fail-closed)`, `integration (real netns lab)`,
    `openwrt e2e`, `openwrt e2e v6 stateful`, `arm64 cross-build + static ELF`,
    `CLI anomaly sweep + config fuzz + lint gates`, `package + verify release
    archives` — all green on `main` `8f30904a`. The next release must be run
    again on the bumped/pinned commits.

## Open items NOT in the scope

- Issue #204 — bearer-token rate limit / lockout (analysis in
  `docs/release/next-backlog.md` row 7: a verifier-first limiter ships no
  brute-force protection; a pre-check throttle locks out shared-address
  clients). Decision still needed.
- LuCI (issue #8), hardware arm64 runtime (issue #7), signed release tags
  (`docs/release/signed-tags-plan.md`).
- The `Host` guard has **no opt-out for a loopback bind** by design; if a
  deployment needs a foreign `Host` on loopback, that is a scope discussion,
  not a v0.3.0 gate.

## Boundaries

Publishing, issue closing, repository/environment/settings changes, tags,
signing and the apk-sign dispatch each require **explicit per-run maintainer
authorization**. The agent never creates/moves/deletes tags, never
signs/publishes releases, never touches secrets/signing keys/the APK anchor,
and never merges PRs.
