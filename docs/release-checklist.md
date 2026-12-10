# GoShiSen-Enforce — Release Checklist (v0.1.0)

Run in order. Every item must pass before tagging.

## 1. Clean-checkout build gate

- [ ] `git clone` the repo fresh (cold clone); `go mod verify` passes.
- [ ] `gofmt -l .` outputs nothing.
- [ ] `go vet ./...` passes.
- [ ] `go test -race ./...` passes (integration tests skip as non-root with explicit reasons).
- [ ] `go build ./...` passes.
- [ ] `make check` passes (fmt + vet + test + build).
- [ ] CLI smoke: `go build -o /tmp/goshisen ./cmd/goshisen`; `--help`, `--version`; missing config exits non-zero.

## 2. Privileged integration suite (root host, in the lab)

- [x] Prereqs verification is now **functional**: `checkPrereqs` verifies an nftables queue rule installs in a throwaway namespace (NFQUEUE present) and asserts `nf_conntrack_count > 0` after a real TCP flow (skip with explicit reason otherwise). Reviewer: `tests/integration/e2e_test.go` `checkNFQUEUERule` / `checkConntrackNFQUEUE`.
- [x] **Positive controls** added to every deny/fail-closed scenario (DeniedTraffic, DefaultDrop, QueueNoListener, StateUnsolicitedInbound, StateInvalidConnection) so a deny assertion cannot pass if the daemon/probe is broken. Verified PASS in the VM (5/5, exit 0). Evidence: `docs/release/positive-controls-ci.md`.
- [x] `sudo scripts/lab.sh up` succeeds; `sudo make integration` runs the full suite (all mandatory tests **must execute; skips are a release blocker**):
  - default DROP; explicit TCP/UDP allow; denied traffic; first-match semantics
  - stateful handshake+echo; unsolicited inbound; INVALID state; timeout/hold; UDP reuse
  - policy reload while established (SIGHUP atomic; old policy kept on failure)
  - DNAT, MASQUERADE, return traffic, NAT+filtering, reload-while-NAT
  - queue overflow (S11): kernel `queue_dropped` grows; warning logged; policy still enforced
  - daemon crash (SIGKILL) → fail-closed drop; restart → recovery; readiness gating
  - hook cleanup scope (host nftables untouched; foreign table survives)
- [x] `sudo scripts/lab.sh down` clean; `ip netns list` shows no `gsh_*` leftovers.
- [x] Teardown also runs after a killed/aborted test (cleanup traps).

**Host-kernel limit (expected on the lab host, not a failure):** this suite needs
a kernel built with `CONFIG_NETFILTER_NETLINK_QUEUE` (and `CONFIG_NF_TABLES`). On
a host without them — the project's lab host kernel is one
(`# CONFIG_NETFILTER_NETLINK_QUEUE is not set`, no module fallback) — both the
local netns lab and `sudo make integration` are **UNRUNNABLE**. Record the CI
`integration (real netns lab, privileged)` job as the evidence and state this
host limit here instead of leaving the item UNVERIFIED (#243).

**Status note (CI validation):** GitHub-hosted CI (ubuntu-24.04, kernel 7.0.0-1017-azure, Go 1.25.14) is green: build job PASS, integration job 21/21 PASS with zero mandatory skips. The three previously-TCG-timeout-bound scenarios are verified: NAT-reload (18.47s), queue overflow (23.70s), state timeout/hold (2.82s/1.81s) — plus reload-while-established (18.48s). Evidence: `docs/release/ci-validation.md`. Draft PR [#1](https://github.com/88kbleirad/GoShiSen-Enforce/pull/1) targets main; release gate is READY pending merge/tag authorization.

## 3. Security & hardening checks

- [ ] No token in argv/logs/metrics; `config show` redacts; sample config has no credential.
- [ ] API binds 127.0.0.1 by default; body limit 16 KiB; server timeouts set.
- [ ] Hook touches only `table inet goshisen`; NAT+filter applied atomically (one `nft -f` transaction).
- [ ] No fail-open path: overflow/queue/hook/parser/engine errors all DROP; `NFQA_CFG_F_FAIL_OPEN` never set.
- [ ] Metric labels bounded (no IP/port/flow-ID); `go mod verify` clean.

## 4. Docs consistency

- [ ] README status, user guide, developer guide, architecture, mvp-scope, SECURITY.md, OpenAPI agree with the implementation.
- [ ] Go version consistent: go.mod `go 1.26.0` + `toolchain go1.27.4`, CI/release `go-version: 1.27.4` (with `GOTOOLCHAIN=local`), Docker image floor, docs `≥ 1.26`.
- [ ] Every documented command is executable from the repo root.

## 5. Release mechanics

- [ ] Tag format: `v0.1.0` (semver). `make build VERSION=v0.1.0` stamps the version. CI workflow now triggers on `v*` tags (added in `f1f09c1`).
- [ ] `git tag v0.1.0 && git push origin v0.1.0` (after privileged suite passes).
- [ ] CI on the tag runs green (build + integration jobs, zero mandatory skips).
- [ ] Version stamp: `make build VERSION=v0.1.0` then `bin/goshisen --version` must print `goshisen v0.1.0` (not `dev`). Guarded in CI (`Verify version stamp` step; `internal/cli.Version` must be a `var`, not a `const` — ldflags `-X` cannot set constants).
- [ ] Packaging: `make package VERSION=$TAG` builds `goshisen-linux-amd64.tar.gz` + `goshisen-linux-arm64.tar.gz` + `checksums.txt` + `sbom.spdx.json`; `make verify-package VERSION=$TAG` validates arch, static linkage, version stamp, checksums, SBOM; archives byte-reproducible. Guarded by the CI `package` job and `tests/package`.
- [ ] Release workflow (`.github/workflows/release.yml`) runs on `v*` tags, builds + verifies, and attaches artifacts to the tag's release as a **draft** (never auto-publishes). Since F-02 (issue #100) the workflow is split:
  - `validate` — S-003 tag guard (pre-checkout) + F-01 pre-tag gate; `contents: read`, no secrets.
  - `build` — checkout, pinned Go 1.27.4 (`GOTOOLCHAIN=local`), tools, `make package`, `make verify-package`, S-005 CLI-archive govulncheck gate; uploads archives/checksums/SBOM as a workflow artifact; `contents: read`, no secrets, no environment.
  - `sign` — `environment: signing` (required reviewer `88kbleirad`; deploy policy: `main` branch + `v*` tag), so the run pauses for approval before the key is resolved; downloads the artifact, verifies every asset against the build's `checksums.txt` (fail-closed), verifies the trust anchor fingerprint `e9b4bf11...`, runs `scripts/release-sign.sh` with `GH_RELEASE_SIGNING_KEY` from the environment, then `gh release create --draft --verify-tag`; `contents: write` only here.
  - A `workflow_dispatch` **dry-run** path (`dry_run: true`, releases only) signs a fixed dummy file with the real key under the environment, prints only the verification result + public-key fingerprint, and creates no release/tag/artifact.
  - The F-02 guard (`tests/ci/release-workflow-guard-test.sh`, wired into ci.yml as `release-workflow-guard`) fails if the signing key escapes the `sign` job, the `sign` job loses `environment: signing` (rule `environment-scoped`), `build` gains write access or an environment, or any `run:` interpolates `${{ github.* }}` (S-003 class).
  - Migration/handover: `docs/release/f02-environment-migration.md` (repo-level secret removal, verification, rollback, post-first-release check).
- [ ] **F-02 pre-flight (CLI signing key):**
  - [ ] A `workflow_dispatch` dry run on `main` has passed (`gh workflow run release.yml --ref main -f dry_run=true`): the stored `GH_RELEASE_SIGNING_KEY` must be a PEM private key whose public half matches `keys/goshisen-release.pub.pem` (`e9b4bf11...` since the 2026-11-28 rotation; verify the backup offline first with `scripts/check-backup-key.sh --key <file>`). Nine dry runs failed on mis-pasted values — `scripts/release-sign.sh` now reports the secret's *shape* / the anchor it belongs to / openssl's own reason, never the value.
  - [ ] `tests/ci/release-workflow-guard-test.sh` is green on the commit to be tagged (`release-workflow-guard (F-02)` job).
  - [ ] **Approval gate:** the `sign` job runs under `environment: signing` (required reviewer `88kbleirad`), so a tag release waits for an approval click. The dry run above therefore needs the same approval. The environment secret `GH_RELEASE_SIGNING_KEY` must hold the production CLI key (fingerprint `e9b4bf11...`): environment scope wins over the repository-level copy, which is removed once a dry run proves the environment scope (`docs/release/f02-environment-migration.md` §0 and §3).
  - [ ] **Anchor rotation (2026-11-28):** `keys/goshisen-release.pub.pem` is the rotated anchor (`e9b4bf11...`); releases up to v0.2.9 verify with `keys/goshisen-release-2026-11-13.pub.pem` (`24215e01...`). Record + validation: `docs/release/release-key-rotation-2026-11-28.md`.
- [ ] **Release-run wrapper (P3.11, issue #142):** `scripts/release-run.sh --tag vX.Y.Z --dry-run` prints the 12-step run (pre-tag gate → tag → release workflow → pin PR → apk A/B → manifest + pin gates → VM smoke → draft upload → production apk signing → signed smoke/attach → publish flip → post-publish sweep) with each step's exact commands, owner and expected evidence, and mutates nothing. `--execute` runs the steps owned by `agent` (1, 5, 6, 12), stops at the first `maintainer`/`manual` step with the exact commands (exit 5/6), refuses a step whose inputs are unset (7), fails closed on a step failure (1) and on a dirty/off-main tree (8), and writes one evidence file per run (`$HOME/release-evidence/<tag>-<UTC>/run.md` + raw step logs). Resume with `--from-step N`. See `docs/release/release-run.md`; guarded by `tests/ci/release-run-test.sh` (`release-run (P3.11)` job).
- [ ] Publish the container image (optional) from the tagged checkout with `--cap-drop=ALL --cap-add=NET_ADMIN --cap-add=NET_RAW` per the Dockerfile guidance.

## 6. Release notes (draft)

- Foundation summary; hardening: queue-overflow monitoring, crash/restart hardening + readiness, supervisor examples, toolchain alignment, security hardening (typed metric enums, sample-config sanitization).
- Explicit note: privileged suite must pass before claiming production readiness; this checklist's §2 is the gate.

---

## OpenWrt release gates (additions)

- [x] OpenWrt package pin: `PKG_SOURCE_VERSION` points to a **pushed**
  commit and `PKG_MIRROR_HASH` is set (verify with `curl -fsSL
  https://codeload.github.com/.../tar.gz/<sha>` + `sha256sum`).
- [x] `make build` produces a **statically linked** `bin/goshisen`
  (`make verify-static` passes); CI build job asserts it via `file` and
  `ldd`.
- [x] OpenWrt SDK build of `package/feeds/goshisen` succeeds from the
  git pin alone (no file:// override), and the `.apk` payload contains:
  init script (with `service_enabled` gate), UCI (netdev `interface`),
  fail-closed policy, static binary, `prerm` that runs `hook cleanup`.
- [x] OpenWrt VM procd lifecycle: start/stop/restart/reload (SIGHUP
  atomic; invalid policy keeps previous + logs), disabled-by-default,
  boot persistence (daemon auto-starts, queues 100/101 bound), respawn
  after SIGKILL with traffic blocked during the gap and no duplicate
  tables, `uci commit` causes no restart loop.
- [x] apk install/upgrade/remove: no fail-open window; `apk del`
- [x] APK signing test path:
- [x] APK production gate wiring:
- [x] APK staging verification:
- [x] APK key custody handoff:
- [x] APK staging verification results:
- [x] Release gate: **dry-run the package build from the exact commit
  before tagging** — run `make package/feeds/goshisen/{download,compile}`
  in a clean official SDK container at the exact commit and record the
  apk sha256 + daemon binary sha256 in /data/ with the commit SHA (the
  mirror hash must be the clean official-SDK value, e.g. 1867a2de... for
  0.2.3). approval record filled,
  `GH_RELEASE_APK_SIGNING_KEY` provisioned (presence-only), anchor merged
  (PR #34, fingerprint `542bb7ae...` verified). Production gate (GitHub
  Actions, SDK container) PASS; clean-VM install/upgrade/uninstall without
  `--allow-untrusted` PASS; unsigned/wrong-key rejected; gate `--sha256`
  rejects tampered/checksum/provenance mismatches; CLI key/anchor
  rejected for APK. Readiness proposal: READY (staging) — feed/release
  publish remains a separate approval. `docs/release/apk-signing-key-custody.md`
  — approval-record template, provisioning procedure (authorized personnel
  only), staging verification checklist, rotation/revocation/recovery
  procedures. Verdict BLOCKED: no approval record, `GH_RELEASE_APK_SIGNING_KEY`
  absent, APK anchor absent; the agent does not create/read/export/rotate
  keys or provision secrets. production-gate fail-closed
  verified at `94bd7df` (missing secret → BLOCKED exit 1); staging
  runbook documented (secret provision → anchor commit+fingerprint →
  gate → /etc/apk/keys/ install → clean-VM install without
  `--allow-untrusted` → production-like negative controls). Verdict
  stays BLOCKED: `GH_RELEASE_APK_SIGNING_KEY` not provisioned, APK
  anchor absent, owner/rotation/rollback records not recorded. `scripts/apk-release-gate.sh`
  (secret-gated sign → `apk-verify.sh --sha256` → provenance manifest;
  fail-closed exit codes) + `.github/workflows/apk-sign.yml` (test mode
  end-to-end; production mode requires `GH_RELEASE_APK_SIGNING_KEY` +
  approved anchor/fingerprint; negative-controls job). Production APK
  signing stays BLOCKED until an approved key/anchor is provisioned;
  never `--allow-untrusted` on the production path; no feed/release
  publish from this workflow. `scripts/apk-sign.sh` signs a
  v3 apk with an ephemeral key; `scripts/apk-verify.sh` verifies against
  a trust dir with an optional `--sha256` full-file integrity gate.
  Verified on a clean OpenWrt VM: `apk add <signed>` succeeds WITHOUT
  `--allow-untrusted` (pubkey in `/etc/apk/keys/`); unsigned and tampered
  apks are rejected by the package manager. Production APK signing
  remains BLOCKED (no approved key/secret); do not use
  `--allow-untrusted` on the production path.
  removes the app-owned `inet goshisen` table (no orphaned queue rule);
  user config survives as conffiles.
- [x] IPv6: `inet` hook queues both families; stateless IPv6 allow/
  deny verified on the VM; stateful v6 verified on kernel 6.12.112 with
  the canonical bidirectional `ESTABLISHED/RELATED` rule pattern
  (issue #5; `docs/release/issue-5-investigation.md`; e2e v6 CI job).
- [x] Flow offloading: daemon WARN + `goshisen_flow_offload_state`
  metric (0 disabled/1 enabled/2 unknown), re-checked every 10 s;
  `offload_policy` (warn|refuse|readiness|enforce) config/UCI plumbed
  with tests; `enforce` disables and verifies (fail-closed if disable
  fails or state unknown), `allow_bypass` diagnostic hatch; `offload
  status/disable` CLI; documented UCI recommendation; live OpenWrt lab
  evidence (`docs/release/offload-lab-evidence.md`).
- [x] Malformed packets: live parse-error path verified on the VM
  (`goshisen_backend_errors_total{kind="parse"}`), fuzz ≥ 60 s clean.
- [x] Recovery path documented and tested: `goshisen hook cleanup`
  restores forwarding after a stop.

- [ ] **Release-tag signature (goal, docs/release/signed-tags-plan.md):** once
  the maintainer configures a signing key and commits the trust anchor,
  sign the release tag and verify `git tag -v vX.Y.Z` passes against the
  committed trust anchor (`docs/trust/allowed_signers` or GPG key);
  record the raw verification output + fingerprint in the release
  evidence doc. Not an active requirement until the key is configured.
- [ ] **Pre-tag pin/version gate (F-01, v0.2.7+):** BEFORE creating the
  tag, on the commit that will be tagged, run
  `scripts/release-pretag-check.sh --tag v<ver>`; it must PASS
  (`PKG_VERSION` == tag version, `PKG_RELEASE` set, working tree exactly
  a commit). The v0.2.6 tag shipped `PKG_VERSION:=0.2.5` and needed a
  post-tag fix because nothing checked this before tagging; a tag cannot
  contain its own hash, so the Makefile on main must carry the release
  version *before* the tag (v0.2.7+ uses two Makefile touches: a pre-tag
  version bump, then the post-tag source pin + mirror hash). Guarded in
  CI by the `release-pretag-gate (F-01)` job
  (`tests/ci/release-pretag-check-test.sh` fixtures: wrong version,
  missing release, dirty tree, missing Makefile).
- [ ] **Pin/version agreement gate (v0.2.4+, issue #49):** after
  tagging, commit the Makefile-only follow-up (pin = the tag commit SHA,
  `PKG_VERSION` = tag version) and run
  `scripts/release-pin-gate.sh --apk goshisen-<ver>-r<rel>.apk
  --tag v<ver> --payload <extracted binary>` with `GATE_TAG_SIGN_CHECK=1`
  (SSH tag signature check; meaningful only once tag signing is
  configured — see `docs/release/signed-tags-plan.md`);
  it must PASS
  (PKG_VERSION == tag version, pin ancestor of tag, empty runtime diff
  over cmd/internal/pkg/go.mod/go.sum/openwrt/files, payload `--version`
  == PKG_VERSION, apk filename == PKG_VERSION-r<PKG_RELEASE>). See
  `docs/release/release-pin-gate.md` for design and procedure.
- [ ] **apk build from the committed recipe (v0.2.9+):** build the
  unsigned package with
  `scripts/build-apk-release.sh --commit <pin-commit> --go-root <verified
  go1.27.4> --label A --out <dir> --work <scratch> --canonical-name`, then
  repeat with `--label B` and require identical apk + payload hashes.
  The script `git archive`s the commit, applies the committed overlay
  `packaging/apk-build/no-golang-host.patch` to a scratch copy (never the
  working tree's `openwrt/Makefile`), folds in
  `packaging/apk-build/sdk-x86_64.config`, verifies the Go tarball/bin
  hashes against `packaging/go-toolchain.env`, uses the SDK digest pinned
  in `.github/workflows/apk-sign.yml`, derives `PKG_MIRROR_HASH`, and
  writes `build-manifest-<label>.json`. Then run the gate with the
  manifest so the artifact is tied to the committed recipe:
  `scripts/release-pin-gate.sh --apk goshisen-<ver>-r<rel>.apk --tag
  v<ver> --payload <extracted> --manifest build-manifest-A.json`
  (plus `GATE_S005_CHECKS=1` and, ideally, the A/B comparison
  `scripts/check-apk-build-manifest.sh --manifest build-manifest-A.json
  --compare build-manifest-B.json`). What this does and does not prove:
  `docs/release/release-pin-gate.md` and `packaging/apk-build/README.md`.
  CI does **not** build the apk (3.18 GB SDK image, feed clones, ~0.9 GB
  scratch per build — measured 2026-11-30: 896 MiB peak / 822 MB work
  scratch / 758 s, so A/B ~1.7 GB (the second scratch inferred) — 10-30 min
  per build, privileged QEMU for the smoke); CI runs
  `tests/ci/apk-build-manifest-test.sh` on every PR
  (`apk-build-manifest-gate (F-01)`) and the payload gates on any apk
  artifact, so recipe regressions still fail before a release.

## Post-release verification (v0.2.3+)

Run after each publish; every item must pass before the release is
declared done.

- [ ] Public re-verification (unauthenticated): `curl -fsSL
  https://api.github.com/repos/88kbleirad/GoShiSen-Enforce/releases/tags/vX`
  → `draft=false`, `prerelease=false`, expected asset count; download
  each public `browser_download_url`; `sha256sum -c checksums.txt`;
  verify the apk against its anchor (`keys/goshisen-apk.pub.pem`,
  fingerprint `542bb7ae…`); verify CLI signatures with the release key
  (`scripts/verify-signatures.sh --require-sign`).
- [ ] Upgrade/negative VM tests: from the previously published unsigned
  apk with an anchor installed and continuous probes (no fail-open),
  then negatives — anchor removed / unsigned / tampered must all be
  rejected (never `--allow-untrusted` on the production path).
- [ ] Issue status sweep: close resolved follow-up issues (e.g. the
  CI-flake tracker) with the fix commit/run reference; leave open only
  items with a pending decision.
- [ ] Immutable releases: confirm `GET
  /repos/88kbleirad/GoShiSen-Enforce/immutable-releases` →
  `enabled=true` (setting enabled 2026-11-15); no asset
  overwrite/deletion after publish. Keep the workflow's `--clobber`
  uploads to the pre-publish draft only — once published, a `--clobber`
  upload fails under immutability, which is the desired guard.
- [ ] CI flake policy: if a post-release main run fails on a
  docs-only commit, prove the flake before touching code (`git diff
  --name-only <tag-commit> main` must be docs-only; compare the same
  e2e job across runs on an identical SHA) and rerun the failed job
  (`gh api -X POST …/actions/runs/<id>/rerun-failed-jobs`) or apply
  the documented readiness-wait fix; record the outcome in the issue.
