# F1 — hook drift: detect-and-reconcile contract under verified ownership boundaries

**F1 status (§§1–12): approved and implemented** (approval gate 3 of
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

**[R7 ownership amendment (§13)](#13-r7-ownership-amendment) is approved.**
It supersedes the historical startup exception in §5 and replacement program
in §6. The exclusive-writer assumption applies to every mutation.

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
- **Migration at `0c11ce5`.** Startup reads the ruleset for offload admission
  and hook inspection. Every start reaching installation ignores the hook
  classification and replaces the table, even on conflict, unknown schema or
  failed inspection. This automatically marks legacy content by rebuilding it
  and can also destroy a foreign table. Runtime reconciliation refuses observed
  conflicts (§6), subject to the limits in §9.2 and §13.1. See R7 in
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
The installed `nft -f` batch is atomic. It carries no condition binding it to
what the separate `nft -a list ruleset` invocation observed. The CLI and kernel
can enforce some stronger conditions (§13.4). F1 uses these mitigations.

1. reconciliation writes **complete state**, so whatever happened in the gap
   cannot produce a partial application-owned ruleset;
2. ownership is **re-checked immediately before the write** (one extra read per
   attempt). Process scheduling and command execution leave a gap of unknown duration.
3. in-process writers are serialized: the watcher is the only reconciler, and
   the startup install happens before the watcher exists;
4. the immediate verification read (§6) can detect drift still visible then.
   Changes after that sample await another observation.

**Residual risk in F1.** Between the snapshot used for the last check and the
kernel processing the replacement, another writer may create a same-name table,
swap the inspected table or insert content into it. The name-based delete can
remove that work. A subsequent intact read can look identical to an uncontested
install. It cannot recover the lost content or guarantee a conflict log.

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
- Drift can occur anywhere in the observation interval. The bypass window can
  be shorter than one interval and is **unbounded** when reconciliation keeps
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

## 13. R7 ownership amendment

**Approved in [#280](https://github.com/88kbleirad/GoShiSen-Enforce/pull/280).**
The baseline in §13.1 and the current column in §13.2 refer to `0c11ce5`.
The implementation uses exclusive creation and strict replacement by table
handle. Generation-aware transactions are deferred. The daemon holds an
abstract Unix socket in its network namespace until shutdown completes.
`hook cleanup` must acquire that same lock and recheck the instance before
retirement. `hook guard` can inspect an existing table while the daemon runs
but needs the lock to create the guard. An unrelated process binding the same
socket name can prevent startup, creation or cleanup. Independent nft writers
remain outside this coordination. See [migration](../installation.md).

### 13.1 Evidence and limits of the current contract

- **Startup exception.** In [Daemon.Run](../../internal/app/app.go#L945-L1048),
  policy selection precedes `readRuleset`. The offload gate can reject startup
  or run a separate disable operation. Once admitted, startup calls `installHook`
  regardless of `obs.Hook`. [InstallContext](../../internal/hook/hook.go#L155-L179)
  adds the table if necessary, deletes it by name and renders `Build` in one
  transaction. An install error exits. A successful install gets a fresh read.
  Failed verification keeps `readyHook` false but still permits NFQUEUE bind
  and the watcher to start. This was the approved migration exception in
  [#279](https://github.com/88kbleirad/GoShiSen-Enforce/pull/279#issuecomment-7689321215).
  It allows loss of an already detected foreign table even with **no concurrent writer**.
- **Runtime.** [regulateHook and reconcileHook](../../internal/app/app.go#L428-L535)
  accept only absent or modified at observation and again before installation.
  The second read can switch between those two states. It compares neither
  table identity nor snapshot versions. Other results skip the write. A
  successful write requires an immediate intact read to restore hook readiness.
- **Classification gap.** [InspectHook](../../internal/hook/inspect.go#L219-L385)
  checks conflicts before content. No recognized target header yields absent.
  A recognized but unterminated table yields unverifiable. A table with no
  objects passes the marker loop vacuously and lacks `forward`, so runtime can
  replace it. The [empty-table fixture](../../internal/hook/inspect_test.go#L151-L157)
  explicitly expects modified. Known role and version checks alone do not
  require a chain to carry the chain role. These are concrete gaps against R7.
- **Scope of evidence.** [C4 and C5](../../tests/integration/hook_drift_test.go#L852-L988)
  cover an unmarked rule **after** healthy startup and a broken read **from**
  startup respectively. C5 expects a successful install, two queue rows and 503
  before testing runtime refusal. C1–C3 exercise recovery, C6 reloads a separate
  table and C7 exercises shutdown. None forces a competing commit inside §9.2.
  The race is a consequence of the operations, with no measured incidence or
  duration here.
- **Trust boundary.** A v1 marker is an administrative convention. A privileged
  writer can copy it. [F1's semantic checks](https://github.com/88kbleirad/GoShiSen-Enforce/pull/279#issuecomment-7688633686)
  also omit some values such as DNAT targets and masquerade interfaces.
  `intact` alone cannot establish full configuration equality or provenance.

### 13.2 Ownership state matrix

Current startup **replace** means an admitted attempt as described above.
Proposed **refuse** means exit without installing or binding at startup, or
hold hook readiness down and continue observing at runtime. **Guarded refresh**
means replace only the verified table instance under §13.4. Each row assumes
the observation lasts until the operation unless row 8 applies.

| State | Current startup / runtime | Proposed startup / runtime | Packet effect while unresolved | Recovery |
|---|---|---|---|---|
| 1. Absent | Replace / repair by name | Exclusive create / same | No application hook. Remaining rules govern forwarding in either scope. | Verify installation, both queues and traffic. On collision inspect anew. |
| 2. Valid marked table | Replace / keep intact | Guarded refresh to apply current config / keep intact | Normal queueing once bound. A surviving queue rule without bypass drops matching packets without a listener. | Verify backend, policy and offload as well as the hook. No operator action if healthy. |
| 3. Modified, positive ownership evidence remains | Replace / repair | Guarded refresh / guarded repair | Missing queue rules can leave `forward-all` dropping via policy or `openwrt` allowing fw4-accepted traffic. Missing chains may remove both protections. | Verify repair. On suspension resolve the cause and restore an intact table or restart under the same checks. |
| 4. Legacy unmarked daemon or boot guard | Replace / conflict | Refuse / refuse even for an exact old shape | Old queue rules may drop with no listener. A surviving drop guard blocks forwarding. Neither proves service availability. | Establish provenance and authorize the specific migration in §13.5. |
| 5. Foreign same-name table, including empty | Replace / conflict for detected foreign content, repair if empty | Refuse / refuse including empty | Foreign rules decide. Empty supplies no enforcement. | Leave it intact. Its owner must resolve the name collision or isolate deployments in separate namespaces. |
| 6. Mixed, unknown or misplaced markers | Replace / conflict for missing or unknown markers, known but misplaced roles can pass ownership | Refuse / refuse | Partial or unexpected rules can forward, redirect or drop independently of policy. | Coordinate with the owner, preserve foreign content and restore a supported complete schema. Never auto-adopt. |
| 7. Unverifiable ruleset | Replace if offload admits / report and skip | Refuse / refuse | Actual path unknown. A read failure alone changes no packets. | Restore read privileges, tooling and complete output. Reinspect before retry. |
| 8. Concurrent external modification | Replace / recheck then replace if still repairable | Discard stale plan on observed change or failed condition / same | Commit order determines the live path. Even a verified hook can disappear later. | Quiesce competing target writers, inspect the surviving state and reclassify. Recover lost data from owner backups. |

**Startup refusal does not guarantee fail-closed forwarding.** Without a hook
there is no application verdict. A surviving drop policy protects only traffic
it reaches. At runtime the active policy, including deny-first recovery, still
applies to packets actually received. Readiness reflects the last observation.
It cannot stop traffic or bound the time to repair.

### 13.3 Approved decision rules

1. Inspect in the target network namespace before any hook mutation. Require a
   successful, complete, unambiguous listing. Distinguish a valid empty ruleset
   from command failure, malformed output and incomplete inspection. If absence
   is uncertain, refuse. A name selects the target and grants no authority.
2. Require positive ownership evidence on existing tables. Require at least one
   recognized marked application chain, only supported chain names and roles,
   and a supported marker on every object in its proper context. For v1 the
   chain role is `marker`, `ct` and both queue roles belong in `forward`,
   `dnat` in `dstnat` and `masq` in `srcnat`. Allow missing expected objects
   and changed configuration only after ownership passes. Reject extra object
   types, unmarked content, unknown schemas and ambiguous parses. Treat an
   empty table as conflict. The dedicated guard in §13.5 is the only additional
   accepted shape. Markers do not authenticate the writer.
3. Use the same authorization on both paths. Startup refreshes even a marked
   intact table because F1 does not compare all configuration values. Runtime
   retains its intact fast path. Immediately before writing, re-read after any
   intervening work, including offload changes. Revalidate the operation, state
   and target identity. On change discard the plan. Never fall back to a
   name-only replacement. Require a fresh intact observation after a write.
4. On startup refusal return a nonzero error before binding queues. Emit a
   bounded diagnostic with phase, family, table, state, reason, action withheld
   and safe recovery. State that enforcement is unconfirmed. Do not promise a
   persistent 503 after exit. After a successful install with failed verification,
   retain F1's degraded running path so surviving queues can still be served.
   At runtime log conflicts on transition and at the §12 rate, set
   `goshisen_hook_present` to 0 and hold `readyHook` false. Do not count
   pre-write refusals as attempted repairs. Count submitted transaction errors
   under the existing bounded retry policy. Reinspect before retry, including
   after uncertain completion. Never infer rollback from cancellation alone.
5. Keep §6–§8 bounds, shutdown cancellation, policy selection, recovery and the
   four-way readiness conjunction. Hook operations must preserve `inet fw4`,
   other families and unrelated objects. Never restore other tables after a
   flush. The separately authorized `offload_policy=enforce` path can remove
   flow rules and flowtables across tables ([disableProgram](../../internal/hook/offload.go#L384-L447)).
   R7 grants no such authority. Check startup ownership before that side effect.
   Exclude a conflicting target from automatic offload mutation on both paths.
   If disabling cannot safely proceed, report the offload failure under its
   existing policy. `allow_bypass` never grants ownership.

### 13.4 Transaction choices and operating assumptions

**Recommended within the current CLI architecture.** Use one atomic batch for
creation or replacement, selected by the last verified observation. Validate
these operations on the supported Linux and OpenWrt combinations before use.

| Condition or alternative | Protection | Limit or cost |
|---|---|---|
| Absent → exclusive `create table` with complete definition | A competing create makes the batch fail with an existing table. No delete. | Reinspect on collision. Ordinary `add` permits an existing table. |
| Owned → strict `delete table inet handle H` and exclusive recreation in one batch | A deleted or replaced instance invalidates the old handle. A failed batch rolls back. | Require a valid nonzero table handle from that exact namespace and snapshot. Refuse if unsupported. Never use `destroy`, a guessed handle or a name fallback. In-place edits retain H. |
| Additional reads, post-checks or a cooperative lock | Reduce stale decisions or coordinate participants. | No exclusion of independent writers. A post-check cannot reconstruct overwritten content. |
| Namespace generation precondition | A guarded netlink batch can reject intervening ruleset commits, including in-place edits. | Requires a different submission path and target support. Unrelated fw4 commits can invalidate work and exhaust retries. |
| Kernel table `owner` flag | Excludes other processes while ownership is held. | Short-lived CLI processes exit after each operation. Default owner lifetime removes the table on exit. `persist` permits takeover of an orphan. A durable owner needs a different lifecycle and compatibility review. |

The [nft manual, Tables](https://netfilter.org/projects/nftables/manpage.html)
explains exclusive creation, handles and owner lifetime. Debian nftables 1.1.3
[maps create to EXCL](https://sources.debian.org/src/nftables/1.1.3-1/src/rule.c/#L1503)
and [encodes table handles](https://sources.debian.org/src/nftables/1.1.3-1/src/mnl.c/#L1100).
Linux 6.12 checks [exclusive creation and assigns a table handle](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c#L1445-L1505)
and supports [strict deletion by handle](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c#L1638-L1671).

**What the kernel can condition.** A generation-aware client could bracket a
complete inspection with `NFT_MSG_GETGEN`, require the same nonzero full
`NFTA_GEN_ID` in the same namespace and send that value as `NFNL_BATCH_GENID`
on batch begin. Linux 6.12 [advances the generation on commit](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c#L10387-L10396),
[checks it under the commit mutex](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c#L10949-L10962)
and [rejects mismatches before processing](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nfnetlink.c#L419-L427).
Zero disables the check. Discard interrupted dumps and stale batches. This
covers intervening commits that advance the generation assuming no wrap. It
cannot authenticate markers or prevent later edits. The two current commands
pass no inspected generation to the write. Merely reading it again leaves a gap.

**Accepted residual risk.** With the approved CLI guards, reserve `inet goshisen`
for one daemon per namespace. Coordinate boot, cleanup and migration with that
writer. Other tools may reload their own tables but must leave the target alone.
An in-place addition after the last snapshot and before deletion can still be
lost. No upper bound on the gap is assumed. Where exclusive administration
cannot be assured, withhold automatic replacement and arrange a maintenance
window or require the generation-aware design. Approval of the CLI approach
accepts this residual risk explicitly.

### 13.5 Upgrade, package and rollback contract

- **Legacy authorization.** [v0.3.1](https://github.com/88kbleirad/GoShiSen-Enforce/blob/v0.3.1/internal/hook/hook.go#L63-L141)
  emits unmarked chains and rules. Automatic shape matching would preserve
  unattended upgrades but cannot distinguish a lookalike. Require a one-time
  operator decision outside normal startup. No persistent force switch,
  automatic adoption on restart, or authorization inferred from package upgrade.
- **Procedure.** Arrange independent forwarding protection or isolate traffic.
  Pause supervisors and all target writers, stop the daemon, save the table
  and verify its namespace, handle, full contents and provenance against the
  installed release and configuration. If uncertain, leave it for the owner.
  For a confirmed legacy table the operator explicitly authorizes and performs
  its retirement during this window. Recheck identity and contents immediately
  before acting. Any change voids approval. Start the new daemon against absence,
  check both families with allowed and denied traffic, then resume supervision
  and remove temporary protection. If verification fails keep protection and
  restore the reviewed backup under exclusive control. Do not use blind cleanup
  or an older binary to resolve a collision.
- **OpenWrt boot.** [S12](../../openwrt/files/etc/init.d/goshisen-boot#L33-L47)
  currently adds an unmarked drop chain, even to an existing table missing the
  chain. Blanket refusal would strand forwarding behind that guard. Ship a
  coordinated guard change with R7. On proven absence create the table and
  guard exclusively in one batch. Leave existing tables untouched and report
  conflicts. Recognize only a dedicated `goshisen:boot-v1` chain marker on
  the sole rule-free `forward` filter chain at priority 0 with policy drop
  and no other objects. Hand it off by guarded replacement without a deletion
  gap. Existing unmarked guards require the legacy procedure. A failed guard
  creation gives no assurance of blocked forwarding.
- **Cleanup and downgrade.** [Cleanup](../../internal/hook/hook.go#L193-L216)
  lists and deletes by name. [OpenWrt prerm](../../openwrt/Makefile#L133-L154)
  invokes it before stop. Stop and join first, apply the same ownership and
  identity checks to deletion, treat proven absence as success, and preserve
  and report conflicts or read errors. Account for the outgoing package's
  scripts **before** upgrade or downgrade. Older scripts and binaries cannot
  provide R7 guarantees. Review the target under maintenance protection before
  invoking them. A restart loop cannot authorize migration.

### 13.6 Acceptance tests

Drive both startup and runtime for every row. Use
scripted observations and operation recording for deterministic unit tests.
For privileged cases use isolated namespaces, real nft and NFQUEUE, separate
IPv4 and IPv6 allowed and denied probes, live listeners and verdict counters.
Capture handles and normalized contents before and after, including unrelated
`inet fw4` and same-name tables in other families. Check exit status or live
readiness as appropriate. Distinguish zero submitted writes from a rejected
batch and verify surviving objects independently of logs.

| Row | Deterministic regression | Privileged acceptance |
|---|---|---|
| 1 | Valid absence selects exclusive create only. Collision invalidates the plan. | Clean startup and C1/C3 recreate only the target. A competing creator survives. |
| 2 | Valid v1, both scopes and NAT. Runtime skips writes. Startup refreshes even on a config-only NAT change. | Restart with changed NAT target and verify traffic. Stable ticks preserve handles and counters. |
| 3 | Missing queue rule with remaining markers, failed install and failed verification. Check backoff, cap and recovery. | Preseed drift and repeat C2 in both scopes. Measure forwarding separately from 503 and verify restoration. |
| 4 | Old daemon and guard fixtures, exact lookalike, repeated restarts and changed snapshot all withhold automatic adoption. | Upgrade from v0.3.1, refuse before authorization, then perform protected retirement and restart twice. Exercise marked S12 handoff, repeat boot, uninstall and downgrade in OpenWrt QEMU. |
| 5 | Empty, foreign chain, set and flowtable fixtures refuse even under enforce or diagnostic overrides. | Preseed and inject foreign or empty tables. Verify survival through startup, ticks, cleanup and package removal. |
| 6 | Unmarked rule, unknown role, future version, wrong role placement and extra guard content all conflict. | Extend C4 to startup and runtime, including mixed schemas. Restore a valid table and check recovery. |
| 7 | Command error, timeout, malformed or truncated output refuse. Distinguish a failed post-write read. | Split C5 into pre-start refusal, failed verification after install and later read outage. Restore reads and verify fresh classification. |
| 8 | Script changes before recheck, at submission and after commit. Cancel at each barrier. Assert no stale retry or readiness resurrection. | Use the synchronization cases below, C6 reloads and C7 shutdown. Verify refusal on missing handle support and rollback on batch error. |

Use a bounded pipe barrier around the real CLI to pause after observation or
immediately before applying a batch. Commit from a second process and release
explicitly. Before the recheck, a detected conflict must prevent submission.
After it, an absent-to-present creation and a delete/recreate swap must each
reject the stale batch without disturbing the winner. Separately characterize
an in-place edit on the same handle in a disposable namespace. Record its
possible loss under the CLI choice. A generation-aware alternative must reject
that stale batch too. After commit, change the table before verification and
require degraded readiness. Keep unrelated fw4 reloads in a separate control.

Retain the four readiness components, active policy and deny-first recovery in
these tests. Check rate-limited actionable diagnostics and bounded retries.
Exercise existing package upgrade and boot tests, privileged integration and
OpenWrt IPv4/IPv6 gates without skips. The QEMU traffic jobs use a staged
binary and `hook guard`. Real APK replacement and removal require separate
package evidence. The isolated namespace suite uses legacy ruleset fixtures.
