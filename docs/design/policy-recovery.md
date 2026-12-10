# Durable-policy recovery contract (proposal)

Status: **implemented (Phase 2), awaiting review/merge.** The maintainer
approved Strategy B with the decisions listed in §5; the code, tests and the
operator procedure below are on the implementation branch.
Baseline: `main` `6c15399` (proposal PR #260), release v0.3.1.

This document is the *verified* statement of what the daemon does today (with
file:line evidence and reproduction), the safety analysis, and the proposed
contract. No production behavior changes until the maintainer approves
§5; the earlier version of this document proposed the same deny-first
direction on narrower evidence.

---

## 1. Current recovery state machine (verified)

Startup order — `internal/app/app.go` `Run` (line 365):

```
loadPolicy()                     app.go:377   compile the configured policy_file
  └─ error                       app.go:379   return  → Run aborts BEFORE any nft
store.Active()                   app.go:386   read the durable active pointer
  ├─ aerr != nil                 app.go:388   warn + counter kind=pointer → keep file policy
  ├─ active == ""                app.go:167- empty store → keep file policy (no warning)
  └─ active != ""                app.go:391
       ├─ ReadPolicy(active) err app.go:392   warn + counter kind=read    → keep file policy
       ├─ Compile(data) err      app.go:396   warn + counter kind=invalid → keep file policy
       └─ ok                     app.go:401   store policy replaces the file policy
king.Replace(snap)               app.go:408   live policy
installHook(rs)                  app.go:503   `inet goshisen` table + queue rule
openQueue(...)                   app.go:521   bind NFQUEUE
ready = true                     app.go:538
```

`store.Active()` (`internal/store/store.go:164`) returns `("", nil)` for a
**missing** `active.json` (line 167) and for a syntactically valid pointer
with an empty `version` (line 176-178); every other failure is an error.
`ReadPolicy` (line 194) refuses symlinks (`safefile.ReadBoundedNoFollow`).

### Case table

| # | State | Today | Counter | Ready | Enforced policy |
|---|---|---|---|---|---|
| S0 | store empty / `active.json` absent | run | — | 200 | configured file (legitimate initialization) |
| S1 | valid pointer + valid stored policy | run | — | 200 | **stored** (authoritative) |
| S2 | `active.json` unreadable/corrupt/symlinked/mismatched/unsafe version | run | `pointer` | 200 | configured file |
| S3 | pointer valid, `<version>.yaml` missing | run | `read` | 200 | configured file |
| S4 | version file unreadable/symlinked/oversized | run | `read` | 200 | configured file |
| S5 | version file invalid YAML / unsupported version / rule errors | run | `invalid` | 200 | configured file |
| S6 | store directory unreadable (permissions) | run | `pointer` | 200 | configured file |
| S7 | configured file invalid/unreadable **and S1** | **abort** (`app.go:379`) | — | n/a | **none** (no hook) |
| S8 | interrupted publication (orphan version) | run | — | 200 | pointer's version (orphan ignored) |
| S9 | disk full / fsync failure during publish | publish fails | `policy_updates_total{outcome="failure"}` | 200 | previous live + previous durable (except the fsync-after-rename case, §9) |
| S10 | concurrent API apply + SIGHUP | serialized by `reloadMu` | — | 200 | last writer wins |
| S11 | restart after S2–S6 | repeats S2–S6 | +1 | 200 | configured file again |

Distinction that matters: **S0 is initialization; S2–S6 are corruption.**
Today both end in "enforce the configured file", which is why corruption can
change the enforcement contract (S0 is the only case where the file is
*meant* to decide).

## 2. Confirmed findings

**F-R1 (widening, high).** On S2–S6 the daemon substitutes the configured
`policy_file` for the authoritative stored policy, with nothing comparing the
two. Reproduced: `internal/app/recovery_test.go:148`
`TestRecoveryFallbackWidensBeyondActivePolicy` — stored active = deny-all,
configured file = allow HTTP, active version unreachable → the live decider
returns **ACCEPT** for an HTTP flow (subtest `recovery_fails…`, line 187).

**F-R2 (widening under a permission failure, high).** Same outcome when the
store directory is merely unreadable: probe result — `kind="pointer"`, live
verdict for HTTP = **ACCEPT**. `store.Active()` error is treated as
"fall back", not as "do not trust the file either".

**F-R3 (recovery blocked by the config file, high).** `loadPolicy()`
(`app.go:377`) runs *before* the store is consulted and `app.go:379` returns
on failure. Probe: a valid stored version 7 + an invalid configured file →
`Run` aborts with `policy: parse: … did not find expected node content`, and
`installHook` is called **0 times** — no `inet goshisen` table, so there is no
GoShiSen enforcement at all, although a valid policy was on disk.

**F-R4 ("refuse" is not fail-closed, high).** A refusal path returns before
`installHook` (app.go:379/503), so forwarded traffic follows the host's /
firewall4's ruleset — a *different* policy, not the fail-closed drop the
project's contract promises. This matches `SECURITY.md` → "Startup failure is
not a drop". Evidence: probe (a) `installHook calls on abort = 0`; `app.go:503`
is downstream of every abort path. **Strategy A must therefore not be
described as fail-closed.**

**F-R5 (unobservable substitution, medium).** The only signals are a `WARN`
log and the counter; `/readyz` stays 200 and `GET /v1/policy`
(`server.go:464`) reports `rules`/`default_action` from the **live** snapshot
while `version`/`policy` come from the **store** (line 468-484) — after S5 it
answers `version: 1, policy: <corrupt bytes>, rules: 0, default_action: DROP`,
i.e. it presents an unusable stored policy as active next to a recovery policy
that is actually enforcing.

**F-R6 (no last-known-good provenance, medium).** The store records only
`active.json` plus immutable `<version>.yaml` files (`store.go:101,143,206,231`).
Nothing records which version was previously active, so "recover the previous
policy" (strategy C) cannot be implemented from existing durable evidence
without a new artifact.

**Verified safe (no change needed):** S8 — an orphan version from an
interrupted publication is never activated (probe: pointer version 1 decides,
orphan version 2 ignored); S9 — `WritePolicy` (`store.go:101`) then
`SetActive` (`store.go:143`) then `king.Replace` (`app.go:741`) means a failed
publish leaves both the store and the live policy on the previous version; S10
— `app.publish` and the API handlers take the same `reloadMu`
(`app.go:725`, `app.go:353` `Mu: &d.reloadMu`, `server.go:573/650`).

**F-R7 (stale references in the security contract, low).** `SECURITY.md:20`
cites `internal/app/app.go:391-393` for the startup abort and `408-410` for
the queue-bind failure; after the audit edits those lines now sit on the
recovery switch and `king.Replace`. The behavior described there is still
correct (an abort path precedes `installHook`), only the citations drifted —
fix them when this contract lands.

## 3. Reproduction evidence

All three runs are local (`go test -race ./internal/app/`), release
v0.3.1 code at `6c15399`:

| Probe | Result |
|---|---|
| `TestRecoveryFallbackWidensBeyondActivePolicy` (existing) | PASS → the widening is real and pinned |
| `TestRunReportsUnusableDurablePolicyOnRecovery` (existing) | PASS → `kind="invalid"` / `kind="pointer"` |
| (a) invalid file + valid store | `Run` error, `installHook calls = 0` |
| (b) store dir `chmod 000` | `kind="pointer"`, live verdict ACCEPT (file policy) |
| (c) orphan version 2, active 1 | recovered active 1, orphan not activated (DROP) |
| (e) `denyAllPolicyYAML` | compiles: `rules=0 default=DROP` → strategy B is feasible |
| (f) corrupt pointer | hook installed, `ready=true`, daemon keeps enforcing |

The probes were a temporary file, deleted after the run; nothing in this
branch changes production behavior.

Privileged packet-level proof (netns lab, NFQUEUE) is **NOT RUN** on this host
(`# CONFIG_NETFILTER_NETLINK_QUEUE is not set`, non-root); it is part of the
post-approval test plan (§7) and runs in CI's `integration (real netns lab,
privileged)` job.

## 4. Recovery strategy comparison

| Axis | A. refuse startup | B. deny-first recovery policy | C. last-known-good |
|---|---|---|---|
| Enforcement safety | **✗ no hook** → host/fw4 governs (F-R4) | **✓** only explicit rules can allow; none exist | ~ only as trustworthy as the provenance |
| Availability | ✗ daemon down (supervisor loop) | ~ forwarded TCP/UDP drop until fixed | ~ |
| Crash consistency | n/a (nothing runs) | ✓ store untouched, restart repeats deterministically | needs a new durable artifact |
| Operational recovery | fix store, restart, hope | publish via API or SIGHUP; store bytes preserved | unclear which policy is chosen |
| Backward compatibility | breaks S7/S0 unless special-cased | changes S2–S6 only; S0/S1 unchanged | new files, new migration |
| Implementation complexity | low | low (`Compile` of a static DROP document) | **high — no provenance today (F-R6)** |

Evidence-based conclusion: **prefer B.** A is not fail-closed (F-R4) and C is
not implementable from existing evidence (F-R6). B reuses the existing store
and publish path and cannot widen by construction (empty rule list).

## 5. Approved contract (implemented)

1. **Store-first resolution.** The durable active policy is authoritative. An
   invalid/unreadable configured file must not prevent recovering it: read the
   store first, and use the file only when the store has **no** active policy
   (S0) or to satisfy SIGHUP.
2. **Init ≠ corruption.** "No active policy" means `active.json` **absent**
   (first boot). A pointer that exists but names no version, is unreadable,
   malformed, mismatched, or symlinked is corruption (S2), as are S3–S6.
   (Tightens `store.Active`'s current `version: ""` → `("", nil)` at
   `store.go:176`.)
3. **Deny-first on corruption.** On S2–S6 the daemon enforces an in-memory
   recovery policy — `version: 1`, `default_action: DROP`, `rules: []` — and
   **never** the configured file. The store is left byte-for-byte untouched;
   no stored version is activated automatically; the last-known-good is never
   overwritten.
4. **Observability.** Existing `goshisen_policy_recovery_failures_total{kind=…}`
   (no new counter needed) + one `ERROR` log naming the reason and the unusable
   version (never policy contents) + `GET /v1/policy` reporting the **live**
   policy with a `recovery` block (`failed`, `kind`, `unusable_version`), and
   never presenting unreadable/invalid stored bytes as active.
5. **Readiness is 503 during a deny-first recovery** (maintainer decision),
   and `/healthz` stays 200: liveness (the process is healthy and enforcing)
   is separate from readiness (its policy is the operator's). Readiness is the
   conjunction of backend-up, the offload contract, and no-recovery-failure,
   each owned by exactly one component, so no watcher can clear or restore an
   unrelated failure. A restart cannot repair a broken store, so the 503 is a
   supervisor/alert signal, not a restart trigger — the `Restart=always` unit
   keeps running the same deny-all policy.
6. **Recovery mode ends only on an explicit publish**: `POST /v1/policy`
   (accepted with `base_version: ""` while the store is unusable) or SIGHUP.
   That publish writes a new immutable version and becomes the new active
   pointer — the *only* automatic-overwrite prevention rule: the daemon never
   repairs or replaces store bytes by itself, and on the first successful
   publish after a failure it preserves the unusable pointer as
   `active.json.corrupt-<UTC>` (sanitized: lowercase, digits, `-`). If that
   archive fails, the publish fails and deny-all stays in force, so the only
   copy of the evidence is never overwritten.
7. **Unchanged guarantees:** nftables ownership (`inet goshisen` only),
   best-effort API/metrics listeners, IPv4+IPv6 queueing, the four
   `offload_policy` semantics and the readiness/blocking distinction from
   `docs/design/offload-disable.md`, and the fail-closed default for
   everything the recovery policy does not explicitly allow (nothing).

**API surface (implemented):**

| Endpoint | During deny-first recovery |
| --- | --- |
| `GET /v1/policy` | `200` with `version: null`, `policy: null`, the live `rules`/`default_action` (`0`/`DROP`), and `recovery: {failed:true, kind, detail, unusable_version}`. The unusable stored bytes are never echoed as active. |
| `POST /v1/policy` | accepted only with `base_version: ""`; archives the unusable pointer, writes a new version, activates it, ends recovery (`201`). A non-empty `base_version` is a `409 version_conflict`. |
| `POST /v1/policy/versions/{v}/activate` | same: `base_version: ""` during recovery; archives, activates, ends recovery. |
| `GET /v1/policy/versions` | unchanged (the archive lives beside, not inside, the version list). |
| `GET /readyz` | `503` until the publish lands; `GET /healthz` stays `200`. |

**Commit point and durability (investigated, §5 of the brief):** the commit
point for "which policy is active" is `rename(2)` in `store.atomicWrite`.
The directory fsync that follows only extends durability across a crash: a
failure there returns a *warning* (not an error) with the pointer already
updated, and the caller applies the policy, so the durable pointer and the
live policy cannot diverge. A crash before the next sync may leave the old
or the new pointer — both are policies the operator asked for, and both are
classified before use (a pointer naming a missing version is corruption, not
a policy). This is deliberately not described as a transactional guarantee:
`fsync` on a directory is best-effort on some filesystems, and the daemon
does not claim more than the filesystem provides.

**Operator recovery procedure (also in `docs/user-guide.md`):**

```bash
# 1. Detect
curl -s localhost:9090/metrics | grep 'goshisen_policy_recovery_failures_total.*[1-9]'
curl -s localhost:8080/v1/policy      # shows recovery: failed
# 2. Preserve the evidence (the daemon does not touch it)
sudo cp -a /var/lib/goshisen /var/lib/goshisen.forensic-$(date +%s)
# 3. Restore enforcement — explicit publish (fills the empty DROP policy)
curl -sX POST localhost:8080/v1/policy/validate -H "Authorization: Bearer $T" -d '{"policy":"…"}'
curl -sX POST localhost:8080/v1/policy -H "Authorization: Bearer $T" \
     -d '{"policy":"…","base_version":""}'
#    or: write the policy file and `kill -HUP $(pidof goshisen)`
# 4. Do NOT delete active.json to "reset" unless you intend first-boot
#    semantics (that re-enables the configured file policy).
```

## 6. Implementation (as landed)

| Step | Change | Tests |
|---|---|---|
| 1 | `store.Active`: an existing pointer with an empty version is an error (S2) | unit: `internal/store` |
| 2 | `app.Run`: resolve the store **before** the file; classify S0 vs S2–S6; build the recovery snapshot via `policy.Compile(denyAll)` | `internal/app` table test over S0–S7 |
| 3 | Recovery state on the `Daemon` (mode, kind, unusable version) + `GET /v1/policy` `recovery` field; CAS accepts `base_version: ""` during recovery | `internal/api` handler tests |
| 4 | Preserve the unusable pointer on the first post-recovery publish | `internal/store` + `internal/app` |
| 5 | Docs: `SECURITY.md` residual gaps, `docs/user-guide.md` §Durability + procedure, `docs/design/architecture.md` §6.5, this file; vi mirrors for the user guide | doc review |

Out of scope (explicitly): performance work, new features, changing offload
contracts, QEMU timeout/retry changes.

## 7. Regression and fault-injection test plan

Deterministic (unit/`-race`):
- S0 → file policy, no counter (first boot unaffected).
- S1 → stored policy decides; no counter (valid persistence survives restart).
- S2/S3/S4/S5/S6 → deny-first: an HTTP flow the *file* would allow is **DROP**ped;
  counter by kind; the configured file is never applied.
- S7 → valid store + invalid file recovers the stored policy (no abort).
- S8 → orphan version never activates (already safe; keep pinned).
- S9 → read-only/`chmod 000` store during publish: publish fails, live + durable
  stay on the previous version, `policy_updates_total{outcome="failure"}`.
- S10 → concurrent `POST /v1/policy` + SIGHUP under `-race`: exactly one policy
  wins, store and live agree, no lost update.
- S11 → restart after S2–S6 repeats deny-first with the store untouched.
- API: during recovery `GET /v1/policy` reports the live recovery policy and
  `recovery: failed`; a publish with `base_version: ""` succeeds and leaves
  recovery mode; `active.json` is preserved.

Privileged packet-level (CI `integration (real netns lab, privileged)`; NOT RUN
locally — no NFQUEUE on this host):
- corrupt the store, start the daemon in the lab netns, send a forwarded
  HTTP flow, assert the packet is dropped by the recovery policy
  (`nft` counter + no ACCEPT verdict) while `/readyz` reports 200;
- with a valid store, the same flow is ACCEPTed (control).

## 8. Compatibility impact (of the proposal)

- Behavior changes only for S2–S6 (deny-first instead of the configured file)
  and S7 (recover instead of abort). S0/S1 are unchanged.
- No new config key is required; `policy_dir`/`policy_file` keep their meaning.
- API: `GET /v1/policy` gains a `recovery` field; `POST /v1/policy` accepts
  `base_version: ""` during recovery. Existing clients keep working.
- `SIGHUP` keeps publishing through the durable pipeline (unchanged).
- The `warn`/`refuse`/`readiness`/`enforce` offload contracts are untouched.

## 9. Remaining risks (after implementation)

- **S9 divergence:** if `SetActive`'s rename lands but its directory fsync fails,
  the durable pointer may name the new version while the live policy stays old;
  the next restart applies the (operator-published) new version. Logged as an
  error; not auto-repaired.
- **Deny-all blackout** on the OpenWrt target after a bad flash (forwarded
  TCP/UDP drop until an operator acts) — the reason the original document
  considered a per-scope default; still an open question, see below.
- An operator who deletes `active.json` re-enters first-boot semantics and the
  configured file policy (documented warning in the procedure).
- Recovery safety is about the *policy*; it does not change the packet path,
  the hook/queue lifecycle, readiness semantics, or offload handling.

## 10. Open questions

- Deny-first default on OpenWrt (`policy_recovery_fallback: deny | file`,
  per-scope default like `hook_scope`) — needs a separate decision.
- Should the recovery mode also hold `/readyz` at 503 (decision 5 above)?
- Should the first post-recovery publish archive the unusable pointer (as
  proposed) or leave it in place?
