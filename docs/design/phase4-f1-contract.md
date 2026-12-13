# F1 — hook drift: analysis and proposed security contract (awaiting approval)

**Status: proposal only. No production code is changed by this document, and the
implementation stops here for a maintainer decision** (approval gate 3 of
`phase4-reliability-investigation.md` §8). Evidence: the privileged reproduction
in `tests/integration/hook_drift_test.go` (#269, runner run 48848334700) and the
code sites named below.

## 1. What the code does today

- The ruleset is installed exactly once: `installHook` (`internal/app/app.go:694`,
  `hook.Install`), and `readyBackend` is stored true right after the queue binds
  (`app.go:727`). It is cleared only on shutdown (`app.go:812,823`).
- `hook.Verify()` already implements the fact that matters — `table inet goshisen`
  exists **and** contains a queue rule — but it is reachable only from the CLI
  (`cmd/goshisen/main.go:82`). Nothing reads the table while the daemon runs.
- The 10 s flow-offload watcher already runs `nft -a list ruleset`
  (`internal/hook/offload.go:202`) plus `nft list flowtables` and parses the
  output. A "our table is present with its queue rule" fact therefore costs **no
  extra syscall and no new subprocess**.
- `/readyz` is `readyBackend && readyOffload && readyRecovery` (`app.go:425`), one
  owner per component.

## 2. Exact conditions that remove the hook (reproduced)

| injection | forwarding outcome | daemon counters | `/readyz` | detection |
|---|---|---|---|---|
| `nft delete table inet goshisen` | denied flow **passes**, answered by its live listener | sockets still bound (2 queue rows), verdict counter frozen → bypassed | 200 for >12 s (>1 watcher tick) | none observed |
| queue rules removed only, `hook_scope=forward-all` | still refused (that chain's policy is `drop`) — fail-closed but silent | bypassed | 200 | none |
| queue rules removed only, `hook_scope=openwrt` | **passes** — fail-open | bypassed | 200 | none |
| `nft flush ruleset` | **passes** (application and any foreign table gone) | sockets bound, bypassed | 200 | none |

Recovery without a fix: an operator/supervisor restart re-installs the hook in
**8.651 s** (measured). A firewall4 reload on OpenWrt recreates fw4's own tables;
the application table is separate (`hook_scope=openwrt` puts our hook after fw4 at
priority `filter + 1`), so a normal fw4 reload does not remove it — but any
management step that flushes the ruleset, or an operator deleting a table by
name, does, and the daemon does not notice.

## 3. Strategy comparison

**(a) Detect and report** — a `readyHook` component owned by the existing watcher,
composed into `Ready()`, a `goshisen_hook_present` gauge and a rate-limited WARN.

- Security effect: none on forwarding; it removes the lie. The queue stops
  deciding (packets are no longer queued) and readiness says so within one
  watcher interval.
- Availability/operational risk: negligible; it only reads.
- Races: the watcher must not write readiness components it does not own — it
  owns exactly `readyHook`, matching the one-owner model (`architecture.md:260`).
  Startup install must set it true; shutdown must clear it (as `readyBackend`
  does).
- Ownership: unchanged; nothing new is created in the kernel.
- Recovery: operator/supervisor driven; measured 8.651 s for a restart.

**(b) Detect and reconcile** — as (a), plus re-running `installHook` when the
table or its queue rule is missing.

- Security effect: restores enforcement automatically; unauthorized forwarding is
  bounded by detection + install latency (≤ ~10 s + install, typically ms).
- Availability/operational risk: the daemon re-creates state an operator may have
  deleted deliberately. Mitigations the contract must fix: only ever the
  application's own table; at most one re-install per watcher interval; a
  rate-limited ERROR and readiness **staying 503** if the re-install fails or
  never sticks (no silent loop, no readiness flap); the re-install must be
  verified (`hook.Verify`) before readiness returns to 200.
- Races: re-install vs startup install vs shutdown must be serialized by one
  owner (the watcher) plus the existing install path; a delete arriving between
  "detected" and "installed" must not produce a readiness flap — verify after
  install, and treat a second disappearance as a new interval.
- Ownership: still only `table inet goshisen`; if a *foreign* table with that name
  appears (a ruleset we did not write), the contract must say we treat the name as
  ours and log loudly rather than silently overwriting something an operator built.
- Recovery: automatic.

**(c) Independent enforcement guard** — a minimal second manager (separate chain
or process) that drops-and-queues, surviving deletion of the application table.

- Security effect: the strongest of the three against the *queue-rule removal*
  cases (packets keep being queued, so they are dropped when nothing drains the
  queue), but it does not survive a ruleset-wide flush, and it adds a second
  enforcement surface that must itself be correct forever — a bug in a guard chain
  that drops fewer packets than intended is a hole in the fail-closed property.
- Availability/operational risk: highest: doubles the nftables surface, needs its
  own lifecycle, versioning and reload semantics, and on OpenWrt must coexist with
  fw4 without touching fw4's tables.
- Ownership: contradicts one-owner-per-component; two components would own
  enforcement of the same packets.
- Verdict: not recommended now. Recorded as the option to revisit if the drift
  window proves unacceptable in operation.

## 4. Detection vs prevention, stated explicitly

- **Detection only** (a): unauthorized forwarding is not prevented. It is *made
  visible*: within one watcher interval readiness stops claiming an intact path,
  the gauge moves, and one WARN names what disappeared. The duration of
  unauthorized forwarding is then whatever the operator or supervisor takes —
  8.651 s in the measured restart path.
- **Reconcile** (b): prevents the *continuation*, not the first packets. The
  window is detection + install (≤ ~10 s). It cannot prevent a deletion that is
  immediately followed by traffic; it bounds how long traffic can pass unwatched.
- **Independent guard** (c): prevents the window entirely for queue-rule removal
  (traffic stays queued → dropped), except under a ruleset-wide flush, and only if
  the guard is itself never removed or misconfigured.

No option changes what happens when the daemon is gone (queue unbound, kernel
drops — the documented fail-closed behaviour).

## 5. Proposed security contract (for approval)

**Invariants**

- **H1 (presence):** while the daemon is running and `/readyz` reports 200, the
  application table exists in the current namespace with a queue rule for each
  bound queue. The presence fact is re-evaluated at least every **10 s**
  (the existing watcher interval; the threshold is part of the contract).
- **H2 (ownership):** the daemon creates, modifies and deletes only
  `table inet goshisen`. It never lists or edits another table's contents, and
  never touches fw4's tables.
- **H3 (cost):** presence is derived from the `nft -a list ruleset` pass the
  offload watcher already makes; no additional periodic subprocess.
- **H4 (honesty):** as long as H1 does not hold, `/readyz` is 503. Readiness
  remains a report: the packet path is never gated on it.
- **H5 (if reconcile is approved):** a missing table/queue rule is re-installed at
  most once per interval, verified before readiness returns to 200, and a
  re-install that does not stick produces a rate-limited ERROR with readiness
  staying 503 — never an unthrottled loop and never a silent success.

**Observable surface**

- `goshisen_hook_present` (gauge 0/1, last watcher evaluation).
- `goshisen_hook_reinstalls_total{outcome=success|failed}` (only if H5 is approved).
- One WARN when presence is lost (rate-limited), one INFO when it returns; the
  WARN names what disappeared (table / queue rule) and, under H5, what was done.

**Guarantees to the operator**

- The daemon never hides a missing hook: within the interval, readiness and the
  gauge reflect it.
- Deleting the application's own table remains possible at any time (it is the
  operator's system); under H5 it will come back, and the log says so.
- No new kernel objects are created beyond the table the daemon already owns.

## 6. Open decisions (maintainer)

1. **(a) or (a)+(b)** — detect-and-report only, or detect-and-reconcile? (b)
   closes the forwarding window but re-creates state an operator may have deleted
   on purpose.
2. **Interval** — is 10 s the right contract threshold, or should presence share
   the offload watcher's existing interval explicitly (same pass, same period)?
3. **Foreign table with our name** — treat as ours (log loudly, repair) or treat as
   an operator-owned object (log and refuse to touch)?
4. **OpenWrt scope** — should reconcile be enabled for `hook_scope=openwrt`
   (fw4 coexistence) or restricted to `forward-all`?
5. **Supervision** — should the documented contract instead be "readiness 503 is
   the signal; the supervisor restarts" (making (a) sufficient), given the
   measured 8.651 s restart recovery?

Until a decision lands, F1/R5 stays **reproduced, not remediated**, and the
existing `hook_drift_test.go` is the regression suite for whichever option is
chosen.
