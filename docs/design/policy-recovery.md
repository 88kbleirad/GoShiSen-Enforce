# Durable-policy recovery contract (proposal)

Status: **proposal — not implemented.** The daemon's current behavior is
documented below and pinned by tests; changing it is a security-relevant
behavior change and needs maintainer sign-off.

## 1. What the daemon does today

Startup order (`internal/app/app.go`, `Run`):

1. compile the configured `policy_file` — an invalid file aborts startup
   (no hook, no queue);
2. read the durable store's active pointer and, if it names a usable
   version, that policy **wins** over the file;
3. if the pointer or the version file is unusable (unreadable, missing,
   invalid, symlinked, naming a mismatched file), the daemon keeps the
   configured file's policy, logs a warning, and increments
   `goshisen_policy_recovery_failures_total{kind="pointer"|"read"|"invalid"}`.

Evidence: `internal/app/recovery_test.go` —
`TestRunReportsUnusableDurablePolicyOnRecovery` (log + metric per kind) and
`TestRecoveryFallbackWidensBeyondActivePolicy` (the widening below).

## 2. The problem

The configured file is a *different* policy from the durable active one. It
is typically older — the operator's last published policy is the one the
API or SIGHUP wrote into the store — and nothing in the recovery path
compares them. So a recovery failure substitutes a policy nobody asked for:

- **Widening (security):** a file that allows traffic the active policy
  denied is enforced after such a restart. Reproduced: durable active
  policy = deny-all, configured file = allow HTTP, active version
  unreadable → the daemon decides `ACCEPT` for an HTTP flow
  (`TestRecoveryFallbackWidensBeyondActivePolicy/recovery_fails`).
- **Narrowing (availability):** the reverse (a stale strict file against a
  newer permissive active policy) drops traffic the operator had allowed.
- Either way the substitution is *observable* (warning log + counter) but
  not *prevented*, and it silently changes the enforcement contract of a
  firewall whose whole purpose is fail-closed behavior.

Attacker view: anyone who can damage the store (or a crash that leaves it
damaged) gets a policy of the *file's* choosing rather than the active
policy — the failure path is the weakest one. A deniable trigger exists:
delete/ corrupt `active.json` or the active version file.

## 3. Options

| Option | Behavior on recovery failure | Fail-closed? | Availability |
| --- | --- | --- | --- |
| **A. deny-first (recommended)** | start an empty `default_action: DROP` policy; the file policy applies only when the store has **no** active policy (first boot) | yes — nothing is allowed that was not explicitly published | forwarded TCP/UDP drops until the operator publishes again |
| B. status quo (file fallback) | enforce the configured file | no — may widen | full |
| C. refuse to start | exit; the nft hook is never installed | no — the host is then governed by fw4/the host firewall alone, i.e. a *different* policy with no GoShiSen enforcement | none |

Option C looks strict but is the weakest: with no hook the box enforces
whatever the surrounding firewall does, which the operator did not choose
for this device. Option A keeps the enforcement boundary where the operator
put it and makes the failure loud in the one direction that cannot be
exploited.

## 4. Proposed contract (option A)

- New config key `policy_recovery_fallback: deny | file`, default `deny`.
  - `deny`: on a recovery failure the daemon enforces an empty DROP policy,
    logs a warning, increments
    `goshisen_policy_recovery_failures_total{kind=…}`, and stays ready
    (it is enforcing a valid policy — an empty one).
  - `file`: today's behavior, for operators who prefer the file's policy
    over a blackout; it must be documented as potentially widening.
- The "no active policy in the store" case (first boot) always uses the
  configured file in both modes: there is nothing to recover, and refusing
  to boot a device from its shipped policy would break fresh installs.
- Supervision: readiness stays 200 in `deny` mode (enforcement is intact,
  policy is empty) — so the operator-facing signal is the metric and the
  warning, plus `/v1/policy` reporting `no_active_policy`/the empty policy.
  A non-zero `goshisen_policy_recovery_failures_total` is the alerting hook.
- The recovery decision is logged with the reason and the version it could
  not restore, never with policy contents.

## 5. Compatibility and migration

- Today's behavior is B; A changes what a damaged store means for traffic.
  That is why this document proposes it instead of shipping it inside the
  audit PR (which only added the log + metric).
- Tests that pin the current behavior and must be flipped with the change:
  `TestRecoveryFallbackWidensBeyondActivePolicy` (second case expects
  `ACCEPT`; under A it expects `DROP`), and the fallback assertions in
  `TestRunReportsUnusableDurablePolicyOnRecovery`.
- Docs to update with the change: `SECURITY.md` (residual gaps),
  `docs/user-guide.md` (config key + recovery section),
  `docs/design/architecture.md` §6.5, and this document.

## 6. Open questions

- Should `deny` also drop the *accepted-connection* state? There is none to
  drop: recovery happens before the queue is bound, and the `King`
  accepted-set starts empty on every restart.
- Should the daemon keep the damaged version file for forensics? It is
  already immutable and untouched.
- Is a `deny` blackout acceptable on the OpenWrt target, where the device
  may be unmanaged after a bad flash? This is the main argument for
  defaulting to `file` on OpenWrt — a per-scope default (like
  `hook_scope`) would need a separate decision.
