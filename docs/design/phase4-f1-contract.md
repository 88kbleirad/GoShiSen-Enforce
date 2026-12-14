# F1 — hook drift: detect-and-reconcile contract under verified ownership boundaries

**Status: approved and implemented** (approval gate 3 of
[`phase4-reliability-investigation.md`](phase4-reliability-investigation.md) §8,
R5). The direction — *detect and reconcile, subject to verified ownership
boundaries* — and the five decisions of §12 were approved on 2026-12-14, and
§11's Phases A–D are implemented: marker comments and `InspectHook` in
`internal/hook`, `InstallContext`, the ruleset watcher, the `readyHook`
readiness component and the bounded repair in `internal/app`, and
`goshisen_hook_present` / `goshisen_hook_reconcile_total{outcome="success"|"failed"}`
in `internal/metrics`. Unit tests: `internal/hook/inspect_test.go`,
`internal/app/hook_drift_test.go`; the privileged regression suite is
`tests/integration/hook_drift_test.go` (the #269 reproduction, now asserting
the remediated behaviour).

Evidence: the privileged reproduction merged in #269
(`tests/integration/hook_drift_test.go`, run 48848334700), the code sites named
below (main `a672e64`), and the nft capability probes recorded in §5.

## 1. What the code did before this change

| fact | site |
|---|---|
| the app owns exactly one table, `inet goshisen` | `internal/hook/hook.go:27` (`Table`) |
| the ruleset is rendered by a pure function — today **without any marker** | `hook.Build`, `internal/hook/hook.go:62` |
| install is one atomic transaction (`add table` + `delete table` + the full definition, via `nft -f /dev/stdin`) | `hook.Install`, `internal/hook/hook.go:137` |
| an "is it there" check exists but is CLI-only (substring match on `nft list table inet goshisen`) | `hook.Verify` `internal/hook/hook.go:156`, reached only from `cmd/goshisen/main.go:82` (`hook status`) |
| install runs unconditionally at startup, then readiness is raised | `internal/app/app.go:731`, `:764` |
| readiness is the conjunction of three independent facts, one owner each | `Ready()` `app.go:461`, components documented at `app.go:355-367` |
| the only runtime read of the ruleset: the 10 s offload watcher, which already runs `nft -a list ruleset` and parses it | `watchFlowOffload` `app.go:266`, interval `app.go:433`, `hook.DetectFlowOffload` `internal/hook/offload.go:199` → `nft -a list ruleset` at `offload.go:202`, parser `parseRuleset` `offload.go:97` |
| shutdown clears readiness before the queue stops and leaves the hook installed (fail-closed) | `app.go:849`, `:860` |
| `hook cleanup` deletes the table with no coordination with a running daemon | `hook.Cleanup` `internal/hook/hook.go:170` |

Nothing reads the table while the daemon runs, so a table that disappears or is
edited stays invisible: `/readyz` keeps answering 200 and packets keep being
forwarded without a verdict.

## 2. Reproduced drift conditions (#269, runner 48848334700)

| injection | forwarding outcome | daemon | `/readyz` | detection |
|---|---|---|---|---|
| `nft delete table inet goshisen` | denied flow **passes**, answered by its live listener | sockets still bound (2 queue rows), verdict counter frozen | 200 for >12 s | none |
| queue rules removed only, `hook_scope=forward-all` | still refused (`forward` policy `drop`) — fail-closed but silent | bypassed | 200 | none |
| queue rules removed only, `hook_scope=openwrt` | **passes** — fail-open (policy `accept`) | bypassed | 200 | none |
| `nft flush ruleset` | **passes** (application and any foreign table gone) | sockets bound, bypassed | 200 | none |

Recovery without a fix: an operator/supervisor restart re-installs the hook in
**8.651 s** (measured). That number is a comparison point, not a bound (see §10).

## 3. Direction: detect-and-reconcile, not detect-only

The earlier revision of this document compared three strategies (detect-and-
report, detect-and-reconcile, an independent guard chain). The decision is
**detect-and-reconcile**:

- **detect-only** removes the lie (readiness and a metric tell the truth within
  one interval) but leaves unauthorized forwarding until a human or supervisor
  acts — 8.651 s in the measured restart path, longer if nobody is watching.
- **reconcile** closes the *continuation* of the bypass: the daemon restores its
  own table, and readiness only returns after a verified install.
- **an independent guard chain** (a second enforcement surface that keeps
  queueing after the app table is deleted) is **rejected**: it doubles the
  enforcement surface that must be correct forever, contradicts the
  one-owner-per-component model (`architecture.md`), and still does not survive
  a ruleset-wide flush.

The condition on (reconcile) is the rest of this document: it may only touch
objects it can *prove* are its own, and it must not claim to prevent bypass.

## 4. Detection states (four, not two)

| state | exact trigger | readiness | reconcile? |
|---|---|---|---|
| **absent** | no `table inet goshisen` in the current namespace | 503 | yes (nothing can be clobbered) |
| **modified** | the table exists and is fully app-owned, but required content differs: the `forward` chain is missing, or its hook/priority/policy changed, or the conntrack rule is gone, or a queue rule is missing, duplicated or bound to the wrong queue number | 503 | yes (all content is proven ours) |
| **ownership-conflict** | the table exists but at least one chain/rule inside it carries no app marker, or carries a marker schema version this binary does not know | 503 | **no** — never write |
| **unverifiable** | the observation itself failed: `nft` missing, non-zero exit, timeout, or unparsable output | 503 | **no** — never act on an unknown state |

"Absent" and "modified" are the two states the instruction names; the other two
exist because the honest answer to "is the application's hook intact?" can be
"something else owns this name" or "I could not look". Treating either as
"repair it" would be the failure mode this contract exists to remove.

Nothing in this section changes the packet path: the queue keeps deciding every
packet it receives, whatever `/readyz` says (§10).

## 5. Ownership mechanism (verified, no markers exist today)

**Marker.** `hook.Build` gains a `comment "goshisen:<schema-version>:<role>"` on
every chain and every rule it emits (`roles: ct`, `queue-v4`, `queue-v6`,
`dnat`, `masq`); the statements themselves do not change. Ownership of the table
is then a property of its *contents*: the table is app-owned iff every chain and
rule inside it carries an app marker of a known schema version.

- **Capability evidence** (probes on the lab nft 1.1.7 and on the CI image's apt
  nftables 1.1.3): chain and rule comments are accepted, stored and printed back:

  ```
  table inet gsh_probe4 { # handle 14
      chain forwardq { # handle 1
          comment "goshisen:marker-v1"
          type filter hook forward priority filter; policy drop;
          ct state { invalid, established, related, new, untracked } counter packets 0 bytes 0 comment "goshisen:ct-v1" # handle 3
      }
  }
  ```

- **Handles** (`# handle N` for tables, chains and rules, visible above) are
  available if a narrower, handle-targeted repair is ever wanted. The contract
  uses the atomic whole-table replacement instead (§6), because that is the form
  the kernel applies all-or-nothing.
- **Text, not JSON.** `nft -j` exists on Debian/Ubuntu nftables 1.1.3 but not in
  every build (the standalone nft 1.1.7 used here answers `Error: JSON support
  not compiled-in`), so verification reads the text output the watcher already
  parses — no new dependency and no second subprocess.
- **Semantic, not textual.** The kernel reorders set elements
  (`ct state { invalid, established, related, new, untracked }` where the app
  emitted `{ new, established, related, invalid, untracked }`) and prints its own
  spacing, so a byte-diff against `Build()` would report drift on a healthy
  table. Verification checks presence and parameters (which chain, which hook,
  which priority, which policy, which queue number, which markers), never
  equality with the generated text.
- **Foreign content inside our table.** One unmarked rule inside `goshisen`
  makes the state *ownership-conflict*: the daemon refuses to touch the table,
  logs an `ERROR` and holds `/readyz` at 503. That is deliberate — an operator or
  a third-party tool putting objects into the application table is a decision the
  daemon must not silently undo, and an `accept` rule there is an enforcement
  hole that only a human can adjudicate.
- **Migration.** The startup install runs unconditionally on every start, so the
  first start of the new binary rewrites the table with markers. There is no
  mixed-version table to reconcile; an older binary reading a newer marker
  version reports conflict and refuses to write (fail-closed, never
  repair-by-overwrite). **Consequence, accepted here and open for a decision:**
  a *foreign* table bearing the application's name is therefore replaced at
  startup without an ownership check — a legacy unmarked table (the owner of the
  name this daemon has always created) and a stranger's table classify the same
  way at that point, so gating the startup install needs a legacy-vs-foreign
  discriminator first. The runtime reconciler never does this (§6); the risk is
  recorded as R7 in
  [`phase4-reliability-investigation.md`](../design/phase4-reliability-investigation.md#7-residual-risk-register-updated).

## 6. Reconciliation contract

- **Action**: exactly the program `hook.Install` already builds — `add table inet
  goshisen`, `delete table inet goshisen`, full definition, one `nft -f`
  transaction. No diff-based edit, no `flush ruleset`, no other table, no other
  family, never `inet fw4` (or anything else firewall4 owns).
- **Precondition**: the state just parsed is *absent* or *modified*; ownership is
  re-checked immediately before the write (§9.2).
- **Bounded attempts**: at most one attempt per observation interval; consecutive
  failures back off from the interval to a **300 s ceiling**, reset on success,
  and a **consecutive-failure cap of 20** suspends automatic reconciliation. A
  suspended repair leaves `/readyz` at 503 and logs one `ERROR` naming the
  operator action needed — never an unbounded `fork`/`exec` loop, never a silent
  give-up.
- **Verified before readiness returns**: after the install, a fresh read must show
  a fully app-owned table with the required content; only then may `readyHook`
  become true, and `/readyz` is still the conjunction with `readyOffload`,
  `readyRecovery` and `readyBackend` (§7). This is what separates "installed"
  from "effective" — the legacy `queue num` syntax installs a table with no
  queue rule, which is exactly the state that must not restore readiness.
- **Bounded command**: `InstallContext` is the only install entry point; the
  reconcile `nft -f` runs with a 5 s timeout. The startup install keeps no
  *deadline* (the process is not ready until it returns) but runs under the
  process's context, which the signal handler cancels — so a wedged `nft` cannot
  outlive the daemon or block shutdown there either. The same treatment covers
  every ruleset read and the enforce-mode offload disable the watcher runs
  (`ListRulesetContext`, `DisableFlowOffloadContext`, through the daemon's
  `nftContext`): the watcher is joined at shutdown, so no command it can be
  inside may be uncancellable.
- **Rate-limited logs**: one `WARN` on losing the hook, one `INFO` on recovery
  (once per state change), `ERROR` at most once per backoff ceiling while repair
  keeps failing, one `ERROR` on suspension.
- **Observable surface**: `goshisen_hook_present` (0/1, last evaluation),
  `goshisen_hook_reconcile_total{outcome="success"|"failed"}` (bounded labels),
  and `/readyz`. No new listener, no new endpoint; the metrics port stays
  loopback-only.

## 7. Contracts preserved

- Policy semantics, deny-first recovery (`readyRecovery`) and the flow-offload
  admission contract (`readyOffload`, `offloadReadinessEffectFor`) are unchanged.
- One owner per readiness component: the new `readyHook` is written by the
  ruleset watcher only, cleared on shutdown like `readyBackend`, and never raised
  after cancellation.
- Fail-closed on crash stays as it is: the hook is left installed, the queue is
  gone, the kernel drops undrained packets.
- Readiness stays a report: no packet is dropped, accepted or delayed because of
  it.
- No new kernel objects beyond the table the daemon already owns; no change to
  the queue bind, the decider, or any packet-path code.

## 8. The 10-second interval is a design parameter, not a bound

The presence fact is re-evaluated on the existing offload watcher cadence
(`app.go:433`, 10 s) from the `nft -a list ruleset` pass that watcher already
makes — no additional periodic subprocess (H3). That cadence is the design
parameter; it is **not** a guarantee:

- detection latency = interval + the `nft` command's duration + scheduling;
- recovery latency = detection + ownership re-check + install + verification
  read, and is unbounded while reconciliation keeps failing (§6);
- the measured 8.651 s restart path (§2) is one observed number, not an SLA.

Operators must not read "10 s" as "at most 10 s of bypass".

## 9. Investigations

### 9.1 Ruleset ownership verification
As §5. Ownership is decided from the marker comments, cross-checked against the
expected structure for the active configuration (scope, queue numbers, NAT
config). One read, no extra subprocess, no write.

### 9.2 TOCTOU between verification and reconciliation
nftables has no conditional transaction: a netlink batch is applied atomically,
but there is no compare-and-swap on a table, so the gap between "I read the
ruleset" and "I write it" cannot be closed by the kernel API. Mitigations:

1. reconciliation writes **complete state**, so whatever happened in the gap
   cannot produce a partial application-owned ruleset;
2. ownership is **re-checked immediately before the write** (one extra read per
   attempt only, not per tick), narrowing the window to the sub-millisecond gap
   between two `nft` invocations;
3. in-process writers are serialized: the watcher is the only reconciler, and
   the startup install happens before the watcher exists;
4. the post-write verification read (§6) catches a deletion that raced the write
   in the next interval and either repairs it again or escalates to the cap.

**Residual risk, accepted and documented**: an unmarked object created *inside*
`table inet goshisen` between the pre-write read and the delete is destroyed by
the reconciliation. This is unavoidable with the available kernel interface; it
is bounded by the ownership precondition (the table is proven app-owned at the
pre-write read) and reported by the ownership-conflict log if it happens while
the daemon looks.

### 9.3 Concurrent firewall4 reloads
firewall4 owns its own tables and chains; a reload replaces those, not ours.
Under `hook_scope=openwrt` the app chain sits at `priority filter + 1` and never
carries NAT, so an fw4 reload neither removes nor reorders it. A flowtable
appearing during a reload is the existing offload contract, unchanged. The one
overlap is a ruleset-wide flush (`nft flush ruleset`, or `fw4`'s own variant),
which removes both fw4's tables and ours → *absent* → reinstall of ours only.
No lock is needed between the two: each `nft -f` batch is an independent netlink
transaction and the kernel serializes them, so neither can observe the other
half-applied. firewall4's objects are never read as a repair target and never
written.

### 9.4 Atomic nftables transactions
One `nft -f` program is one transaction: all of it or none of it (pinned by
`TestInstallProgramIsAtomic`, `internal/hook/hook_test.go:202`). Every app
mutation uses that form, so the application can never leave a partial table. A
partial table can therefore only come from outside — which is why it is a
*detection* state to repair, not a state the daemon produced.

### 9.5 Partial rule removal
Any single missing or altered required element is *modified*: `/readyz` 503
within ≤1 interval, then the atomic replacement restores the whole table. Scope
matters while it is degraded, and the contract must say so: with
`hook_scope=forward-all` the forward chain's `policy drop` keeps traffic
fail-closed for packets the queue rules no longer deliver (silent, not open);
with `hook_scope=openwrt` the policy is `accept`, so packets that stop being
queued are forwarded — the bypass case that motivates 503 plus repair.

### 9.6 Full ruleset flush
The table and every hook are gone; the daemon's queue sockets stay bound
(nfnetlink_queue rows survive a ruleset flush). State *absent* → reinstall, which
re-creates the table and re-targets the same queue numbers. The flush also
removes firewall4's tables — an operator/fw4 action the daemon does not restore.

### 9.7 Reconciliation failure
An install error, or a post-install verification that still shows absent or
modified, counts as a failure: `outcome="failed"`, readiness stays 503, the
backoff grows to the ceiling, and the consecutive-failure cap suspends repair
with one `ERROR`. The bounded resources are explicit: attempts per interval, the
ceiling, the cap, the command timeout, and the log rate. A suspended repair is
never silent, and readiness never flaps back to 200 on an unverified install.

### 9.8 Cancellation and shutdown ordering
- the watcher waits on a timer in the same `select` as `ctx.Done()` (the F2
  pattern), so cancellation is prompt;
- no reconciliation starts after cancellation, and every command the watcher
  runs — the observation read, the pre-write re-check, the install and its
  verification read, the offload disable — is context-bound (5 s, and cancelled
  by shutdown), so neither a tick nor the shutdown join can hang on `nft`;
- the watcher goroutine is joined before `Run` returns, so no `nft` child can
  outlive the daemon and no table can be re-created after the process is gone;
- `readyHook` follows the existing rule: readiness is never raised during
  shutdown (`app.go:249-259`), and the hook itself is left installed
  (fail-closed), exactly as `readyBackend` is cleared before the queue stops;
- `hook cleanup` while the daemon runs would be undone by the next
  reconciliation; the contract documents "stop the daemon before removing the
  hook" instead of adding a second writer.

## 10. What this cannot do

- **Detection and reconciliation cannot guarantee zero unauthorized forwarding
  while the enforcement hook is absent.** If the table is gone, packets are not
  queued: whatever the other rules in the namespace say decides them (fail-open
  in `openwrt` scope and after a full flush; fail-closed only for packets a
  surviving `drop` policy still catches in `forward-all` scope). Every packet in
  that window is decided without an application verdict.
- **Readiness degradation prevents no packet from bypassing.** `/readyz` 503 is
  a report: it stops the system from *claiming* the enforcement path is intact,
  and it is the signal a supervisor or operator acts on. It is not a mitigation
  for the bypass, and must never be described as one.
- The bypass window is at least one observation interval (10 s by design, plus
  the command and scheduling), and it is **unbounded** when reconciliation keeps
  failing (the cap suspends repair and hands the problem to the operator).
- Reconciliation restores the *application's* enforcement, not firewall4's, and
  not any other packet-path property.
- The measured 8.651 s restart recovery is an observed operator path, not a bound
  this contract provides.

## 11. Implementation plan (approved; implemented as Phases A–D)

**Phase A — `internal/hook` (pure, unit-testable; no process wiring)**

| step | change | acceptance |
|---|---|---|
| A1 | `Build` emits the marker comments of §5; statements otherwise unchanged | existing `Build` tests + the nft syntax check (`hook_test.go`) stay green; a diff of the rendered programs shows comment lines only |
| A2 | new `InspectHook(text string, want Ruleset) (State, Detail)`: pure parse of `nft -a list ruleset` output → absent/modified/ownership-conflict/unverifiable(parse) plus what differed | table-driven unit tests over fixtures captured from a real kernel (including the kernel's reordered set rendering and the `# Warning: table … is managed by iptables-nft` lines) and over the four #269 injections |
| A3 | `InstallContext(ctx, rs)` is the only install entry point (the unbounded `Install` wrapper is gone); startup passes the process context, the reconciler a 5 s one; `Verify`/`Cleanup` behaviour unchanged | timeout test with a stub binary that hangs; the startup install receives a context without a deadline that cancellation ends; failure paths keep the error text |

**Phase B — `internal/app` wiring**

| step | change | acceptance |
|---|---|---|
| B1 | `watchFlowOffload` becomes the ruleset watcher: one `nft -a list ruleset` per tick, parsed once, feeding both the offload report and `InspectHook`; new `readyHook` (its single owner); `Ready()` becomes the four-way conjunction | unit tests with a scripted detection seam: each of the four states sets/clears only `readyHook`; the offload and recovery components are never touched by the new path |
| B2 | reconcile on absent/modified: pre-write re-check, `InstallContext`, post-write verification read, backoff/ceiling/cap, rate-limited logs, joinable goroutine | unit tests: bounded attempts and backoff growth, cap → suspension, no readiness raise on a failed or unverified install, prompt cancellation, no reconcile after cancel |
| B3 | metrics `goshisen_hook_present`, `goshisen_hook_reconcile_total{outcome}` | registry tests: series present, labels bounded, no value fabricated before the first evaluation |

**Phase C — privileged verification** (extends `tests/integration/hook_drift_test.go`
in the existing privileged CI job, which fails on any skip)

| test | asserts |
|---|---|
| C1 `nft delete table inet goshisen` | `/readyz` 503 within ≤2 intervals, hook reinstalled, denied flow refused again, readiness 200 only after the verified install |
| C2 remove only the IPv6 queue rule | 503 → repaired; the `forward-all` variant keeps refusing traffic while degraded, and the `openwrt` variant's fail-open window is measured and reported |
| C3 `nft flush ruleset` | repaired (and firewall4's tables are untouched by the repair) |
| C4 insert a foreign rule into `goshisen` | 503 + `ERROR`, **no write**, the foreign rule still present after ≥2 intervals |
| C5 fail the observation (`runNft` seam in unit tests; the privileged job covers absent/modified/conflict) | 503 while unverifiable, no reconciliation attempt |
| C6 concurrent fw4-style reload while the daemon runs | no interference, no spurious hook 503 (offload state may legitimately move) |
| C7 SIGTERM during a forced drift | clean exit, no `nft` child left, no post-shutdown table re-creation, `hook cleanup` with the daemon stopped still works |

**Phase D — documentation**: `SECURITY.md` (the §10 non-guarantee),
`docs/design/architecture.md` (readiness components + the drift contract),
`docs/user-guide.md` (what 503 means, what the daemon repairs, what it never
touches), and the R5 row of the investigation.

**Non-goals**: no second guard chain, no packet-path change, no change to the
policy/recovery/offload contracts, no new listener, no automatic firewall4
interaction, no attempt to make readiness a mitigation.

## 12. Decisions (approved 2026-12-14)

| # | decision | approved |
|---|---|---|
| 1 | **Ceiling and cap**: backoff ceiling 300 s, consecutive-failure cap 20 (after which repair is suspended, readiness stays 503, one ERROR) | yes |
| 2 | **Conflict logging rate**: one `ERROR` per state change plus one per ceiling while the conflict persists | yes |
| 3 | **Post-install verification**: an immediate read (not the next tick's pass), because "installed but not effective" is a real state (`queue num`) | yes |
| 4 | **`openwrt` scope**: reconciliation there too — the bypass window is real; a deliberate fw4-side removal is handled by stopping the daemon first, and only `table inet goshisen` is ever written | yes |
| 5 | **`hook cleanup` vs a running daemon**: document "stop the daemon first" rather than adding a second writer or an IPC handshake | yes |

`tests/integration/hook_drift_test.go` (#269) is the regression suite the
implementation is measured against.
