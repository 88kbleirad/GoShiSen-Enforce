# Proposal — v0.3.1 scope (after v0.3.0)

**Status: scope decided; prep commits not yet opened; release not cut.** Base:
`main` at `a246e2422aef84963277c1d98d92d9d9fef47b86` (2026-12-08). The v0.3.0
tag is `59918e2c2fc6a194bbd399e040744a4cc251ad8b` (tag object
`889ebfb4d7edc7aa928c234a4c6f1bddc73341b8`); **4 commits** have landed since,
all through merged PRs. Toolchain unchanged: **go1.27.4**
(`packaging/go-toolchain.env`).

CI on the base: `main` run
`48036688674` = **success** (21 jobs, including the privileged
`integration (real netns lab)`, `openwrt e2e` and `openwrt e2e v6 stateful`);
PR checks 42/42 on #244, the last commit merged.

**Preparation order.** The scope-and-notes PR (this file and
`docs/release/v0.3.1-notes.md`) merges first. A separate
`PKG_VERSION:=0.3.1` bump PR follows, touching `openwrt/Makefile` only and
merging last before the tag. Neither preparation PR has been opened.

**Local recipe rehearsal (2026-12-08).** A test build at local commit
`71ec8f301d979ede18d1b191d628355fd2d42492` combined the base with the prepared
docs and version bump. It completed in 8 minutes 45 seconds with
`PKG_VERSION:=0.3.1`, `PKG_RELEASE:=99` and label `dry`. The manifest replay,
payload Go minimum and binary-mode vulnerability gates passed. The unsigned
apk is `b17edd33fce3bb1ccc9813975cfbf3c26862d58d56605d76fbecd2dbaf3d4f9a`;
its payload reports `goshisen 0.3.1` and embeds go1.27.4.

This verifies the recipe and version bump, not the unreleased throttle code:
the payload still comes from source pin `59918e2c` (v0.3.0). The derived
tarball hash `c6eeb27693e94300e7150b3c1c833a020f4351bcead732d7d362230a7f0a76f8`
belongs to that old pin packaged under the new version name. It must not be
reused as the post-tag source hash. The rehearsal was not on a PR-2 head;
that exact-commit gate remains outstanding. Release step 5 still requires
the A/B build at the post-tag pin commit.

**Version: `v0.3.1`, not `v0.4.0`.** The rule the repo applied for v0.3.0 is
that a *minor* bump under semver `0.y.z` is for operator-visible behaviour
changes, one of them a refusal that breaks a working deployment. The patch
precedent is v0.2.10: "security-hardening release with runtime changes **for
invalid or unsafe input only**". The v0.3.1 behaviour change is of the second
kind:

1. It exists only where the operator has already opted in
   (`allow_non_loopback_api_host`, off by default, documented as a thing to keep
   off). A loopback-bound listener — the default — is not throttled at all, so
   the default deployment's behaviour is unchanged.
2. Where it applies, it triggers only after repeated **failed** authentication:
   5 failures inside a minute from one source, or from one `/64`. A client that
   authenticates successfully is unaffected unless a failing source shares its
   budget.
3. Config keys, flags, metric names and labels stay unchanged. The `429`
   response, `Retry-After` header and `throttled` audit outcome are explicitly
   documented additions since v0.3.0. The change tightens authentication on the
   exposed listener; a client sharing a budget with failed attempts may be
   temporarily refused even when it supplies the correct token.

The target is v0.3.1: a security-hardening patch on the opt-in authentication
failure path, consistent with the v0.2.10 precedent. The UPGRADE section states
the shared-budget consequences for operators.

## What is IN v0.3.1 (decided)

The throttle work merged after the v0.3.0 tag, plus the packaging and docs
commits that were already on `main`. **The enforcement path does not change in
this release** (`internal/packet`, `internal/policy`, `internal/hook` are
untouched) — unlike v0.3.0, which changed it.

| PR | commit | change | operator-visible behaviour |
| --- | --- | --- | --- |
| #236 | `e841c47` | `internal/api/server.go`, `internal/api/throttle.go` (new): active lockouts are checked before token comparison, and failed comparisons count toward a lockout. Five failures inside a minute start a `429` + `Retry-After` lockout (30 s, doubling to 30 min); state is capped at 1024 records with a 1 h idle expiry; one `throttled` audit line is emitted when a lockout starts | Exposed API listeners now delay repeated failed authentications. The default loopback bind is unaffected. No new config key or metric name. |
| #244 | `a246e24` | IPv6 `/64` grouping, mapped-v4 folding and zone stripping; unlocked records evicted before active lockouts; if all records are locked, the soonest-expiring one is evicted; idle expiry below the cap | Sources inside one `/64` share a budget. An unlocked-source flood cannot erase an active lockout, though an all-locked table still requires eviction. |
| #237 | `319973c` | `openwrt/Makefile`: `PKG_SOURCE_VERSION` = the v0.3.0 tag commit, `PKG_MIRROR_HASH` = the derived value | none (packaging) |
| #238 | `0093630` | `docs/release/v0.3.0-notes.md`: the published notes filled from the release artifacts | none (docs) |

Runtime Go implementation files touched since v0.3.0:
`internal/api/server.go` and `internal/api/throttle.go` (new). Tests also change
in `internal/api/throttle_test.go` and `internal/api/nonloopback_test.go`.

No config key was added, removed, renamed or re-defaulted; no Prometheus metric
name or label was added or changed.

## Breaking / upgrade items (what the notes and the guide must say)

1. **A listener bound beyond loopback throttles failed authentication (#236).**
   `429` + `Retry-After` after 5 failed bearer-token attempts from one source
   inside a minute (30 s, doubling per consecutive lockout to 30 min). Only with
   `allow_non_loopback_api_host`; a loopback bind is never throttled, because
   every local client shares `127.0.0.1`.
2. **A correct token cannot lift an active lockout (#236).** A success on an
   *unlocked* source clears its failure history and streak; a correct token from
   a *locked* source is refused until the lockout expires, because the `429` is
   decided before the compare. One `throttled` audit line per lockout.
3. **IPv6 sources share one budget per `/64` (#244).** IPv6 addresses within
   one `/64` share a budget; IPv4 clients behind one NAT or proxy share the
   budget of the peer address the API sees. Mapped IPv4 addresses fold onto
   plain IPv4, zones are dropped, and `X-Forwarded-For` is not trusted.
4. **Unlocked source records are evicted before active lockouts (#244).** The
   all-locked fallback remains the soonest-expiring lockout. The 1 h idle
   expiry now applies below the cap too.

## Gates (this release's status)

1. **Pre-tag version bump PR (#231's model) — not opened.** The prepared patch
   touches `openwrt/Makefile` only: `PKG_VERSION:=0.3.1` and the same comment
   blocks as #231. `PKG_RELEASE` stays `1`; both pin values remain unchanged.
   The patch is +5/−5; #231 was +8/−7 because it also reflowed its NOTE block.
   The executable field set is the same.
2. **`scripts/release-run.sh --tag v0.3.1 --dry-run`** — verified on the base:
   rc 0, 12 steps, nothing executed. See [`docs/release/release-run.md`](release-run.md).
3. **Step 1 (agent) and step 2 (maintainer).** The direct pre-tag version gates
   passed on the local bump commit. They must run again on merged main, with
   the F-01 check pinned to the commit selected for tagging. No tag was created.
4. **Step 3:** the release workflow `validate → build → sign`, draft release
   from the tag (`--draft`; never auto-publishes), `sign` behind the `signing`
   environment.
5. **Step 4:** the post-tag pin PR — `PKG_SOURCE_VERSION` = the v0.3.1 tag
   commit, `PKG_MIRROR_HASH` = the derived value, comments restated.
6. **Step 5:** the apk A/B build at the **pin commit** (`check-apk-build-pin.sh`
   refuses the tag commit), 10–30 min and roughly 1.7 GB of scratch per build.
7. **Step 6:** `check-apk-build-manifest.sh` A/B equality +
   `release-pin-gate.sh` with `GATE_S005_CHECKS=1` (payload Go version and
   `govulncheck -mode=binary`).
8. **Steps 7 and 10 — the lab gates.** Both smoke runs (unsigned, pristine
   no-daemon image; signed-apk upgrade with a step-10 verdict that step 11
   checks before publishing). The enforcement path did not change, but these
   remain release gates on the release's own artifacts.
9. **Checklist §2 privileged suite — CI-only evidence.** The local run needs a
   kernel with `CONFIG_NETFILTER_NETLINK_QUEUE` (and `CONFIG_NF_TABLES`); the
   project's lab host kernel is built without the queue option and carries no
   module for it, so the netns lab and `sudo make integration` are unrunnable
   there. The CI `integration (real netns lab, privileged)` job on the tagged
   commit is the evidence; §3 is static and unaffected.
10. **Steps 8–9:** the unsigned apk into the draft; the production
    `apk-sign.yml` dispatch (needs the `signing` environment approval).
11. **Steps 11–12:** the publish flip (refuses without a step-10 verdict for
    this tag) and the post-publish sweep.
12. **CI already covering the base:** 21 jobs green on `main` `a246e242`,
    including both govuln gates, `apk-payload-go-gate`,
    `apk-build-manifest-gate`, `verify-release-assets exit codes`, `apk-verify
    negative exit codes`, `harness verdict writer`, `release-run`,
    `release-tag-guard`, `release-pretag-gate`, `release-workflow-guard`,
    `check-backup-key`, `sign + verify release artifacts (test key,
    fail-closed)`, `arm64 cross-build + static ELF`, `package + verify release
    archives` and the three privileged jobs. The release must run them again on
    the bumped and pinned commits.

## Open items NOT in the scope

- #239 `openwrt-console.py --wait` (lab tooling), #240 `e2e-runner.sh`
  `losetup -D` scope (developer tooling), #241 the `apk verify` wording in the
  release docs, #242 the "reproduce an apk" note, #243 the checklist's host-kernel
  limit. None is a user-visible behaviour issue for v0.3.1; the notes state the
  CI-only privileged-suite evidence as a limitation and do not claim any of them
  fixed.
- LuCI (issue #8), hardware arm64 runtime (issue #7), signed release tags
  (`docs/release/signed-tags-plan.md`).

## Boundaries

Publishing, issue closing, repository/environment/settings changes, tags,
signing and the apk-sign dispatch each require **explicit per-run maintainer
authorization**. The agent never creates, moves or deletes tags, never
signs or publishes releases, never touches secrets, signing keys or the APK
anchor, and never merges PRs.
