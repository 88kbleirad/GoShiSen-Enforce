# Security Policy

## Project status

GoShiSen-Enforce is a lab firewall under active development (hardening/release). It implements policy enforcement over NFQUEUE with kernel-side conntrack state and nftables hooks, a localhost REST management API, and bounded-cardinality Prometheus metrics. It is **released**: the latest release is **v0.3.1** (2026-12-09; earlier releases go back to v0.1.0 — see [Releases](https://github.com/88kbleirad/GoShiSen-Enforce/releases)). It remains a lab/edge firewall under active development: validate it in your own environment before relying on it for production networks. Tests requiring root (privileged integration suite) are gated and never falsely reported as passing.

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainer, **not** via a public issue:

- Open a [private security advisory](https://github.com/88kbleirad/GoShiSen-Enforce/security/advisories/new) on GitHub, or
- contact the maintainer listed in `LICENSE` / the repository owner.

Include: affected version or commit, a description, reproduction steps, and the impact you believe it has. We aim to acknowledge reports within a few days.

## Scope notes for reviewers

- The daemon runs as **root** (or with `CAP_NET_ADMIN`/`CAP_NET_RAW`) inside a dedicated network namespace; it modifies only the app-owned nftables table `inet goshisen` in the current namespace and never touches the host firewall.
- Fail-closed behavior is a core property: a stopped, crashed, or overloaded engine (queue overflow) must result in dropped traffic, never bypassed traffic. The backend never sets `NFQA_CFG_F_FAIL_OPEN`.
- **Startup failure is not a drop.** If the hook cannot be installed — no `nft` binary, or the `nfnetlink_queue`/`nft_queue` kernel modules are missing — the daemon exits before it serves (`internal/app/app.go:391-393`) and leaves **no** `inet goshisen` table: there is **no enforcement**, which is not the same as the fail-closed drop above. Firewall4 (OpenWrt scope) or the host's own rules stay in charge. Check with `nft list table inet goshisen` (no output = the hook is not loaded). When the queue bind fails *after* the hook was installed (`internal/app/app.go:408-410`) the daemon also exits, but the installed hook stays and queued packets are dropped.
- The API binds to loopback by default; administrative mutations require a bearer token that is never accepted via argv, never logged, and redacted in `config show`.
- Metric labels are bounded enums; no IPs, ports, or flow IDs appear as labels.
- Reports about the design (not only the code) are welcome against `docs/design/architecture.md`.

## Threat model (router deployment)

This section states what the daemon enforces and where residual gaps are,
based on the OpenWrt lab validation (25.12.6, QEMU).

### Enforced

- **LAN→WAN IPv4/IPv6 TCP/UDP forwarded traffic** is queued (IPv4
  queue `100`, IPv6 queue `101`) and decided by policy before it is
  forwarded. A DROP verdict drops the packet; ACCEPT lets firewall4
  continue.
- **Fail-closed in every state**: daemon stopped, crashed, crash-
  looping, queue overflow, malformed packet, or missing conntrack
  attributes all result in DROP (never ACCEPT). `NFQA_CFG_F_FAIL_OPEN`
  is never set; the nft queue rule never uses `bypass`.
- **Router-local traffic** (SSH to the router, LuCI, DNS, DHCP) never
  traverses the forward hook, so management stays reachable even when
  forwarding is fully blocked.

### What an attacker on the LAN can do

- Send traffic toward WAN that the policy does not explicitly allow: it
  is dropped (default action DROP) — including IPv6, which is queued
  like IPv4.
- Saturate the queue (queue overflow): the kernel drops the excess and
  the daemon records `goshisen_queue_overflow_total`; enforcement keeps
  failing closed.
- Send malformed/truncated packets: they are parsed defensively (never
  panic; fuzzed), recorded as parse errors, and dropped.

### What an attacker on the WAN can do

- Send unsolicited inbound TCP/UDP: firewall4's established/related
  rules and the daemon's policy drop them (no hidden ACCEPT).
- Attempt to evade the policy via IPv6: IPv6 is queued on a dedicated
  queue; no family bypass exists.

### Residual gaps

- **Flow offloading**: software/hardware flow offloading (fw4
  `flow_offloading` or `flow_offloading_hw`) makes established flows
  skip nftables entirely. The daemon detects offloading and emits a
  high-severity WARN plus `goshisen_flow_offload_active 1` (and the
  richer `goshisen_flow_offload_state`), re-checked every 10 s.
  `offload_policy` decides what happens to that gap: `warn` (default)
  only reports; `refuse` aborts startup before the hook is installed
  (fail-closed by absence, system untouched); `readiness` keeps
  enforcing but keeps `/readyz` at 503 while offloading is active; and
  `enforce` actively deletes the detected flow-offload objects at
  startup — and refuses to start when the delete does not take effect,
  or when detection is unknown — and at runtime re-checks every 10 s:
  `/readyz` is 503 while the state is `enabled` (gap present), `failed`
  (the disable did not take effect), or `unknown` (detection cannot
  run), and returns to 200 only when the ruleset is provably clean
  (`disabled`). Readiness is a report, never a packet-path action: the
  queue keeps deciding packets while `/readyz` answers 503, so a
  readiness degradation is not a block — the 503 is the signal a
  supervisor acts on. One known race is recorded in
  `docs/design/offload-disable.md` §8: if the NFQUEUE backend dies, a
  watcher tick can re-assert `/readyz` 200 before the daemon exits. It is
  an **unreproduced risk whose window has not been measured** (no duration
  is claimed); it has no packet-path effect — fail-closed — and `warn`/
  `refuse` never touch readiness. Only `enforce` (an explicit opt-in) modifies the
  user's firewall, and only by deleting flowtables and `flow offload`/
  `flow add @` rules; `allow_bypass` restores warn semantics for
  diagnosis and never touches readiness. Disable offloading on routers
  that rely on GoShiSen enforcement.
- **Hook drift is detected and repaired, never prevented**: nothing in the
  kernel announces that `table inet goshisen` was removed, so `nft delete
  table inet goshisen`, a ruleset-wide `nft flush ruleset`, or an operator or
  tool editing the table takes enforcement away while the daemon keeps
  running. The daemon re-reads the ruleset every 10 s — the read the
  flow-offload check already made, one `nft -a list ruleset`, no extra
  process — and classifies its own table: **intact**, **absent**,
  **modified**, an **ownership conflict**, or **unverifiable**. Ownership is
  proven by a marker comment (`comment "goshisen:<role>-v1"`) on every chain
  and rule the daemon writes. Absent and modified tables hold `/readyz` at 503
  and are repaired with one atomic re-install whose result is verified by a
  second read before readiness may return; the repair is bounded (backoff to a
  300 s ceiling, 20 consecutive failures suspend it, a 5 s command timeout,
  rate-limited logs). An ownership conflict — any chain, rule or set in the
  table without a known marker, or a marker this binary does not know — and an
  unverifiable read are reported and **never written**: the daemon does not
  overwrite what it cannot prove is its own. **This is detection and repair,
  not prevention**: while the table is gone, packets are not queued at all and
  the remaining rules decide them — fail-open in `openwrt` scope (the
  application chain's policy is `accept`), fail-closed only for traffic a
  surviving `policy drop` still catches in `forward-all` scope. `/readyz` 503
  stops the daemon from *claiming* an intact enforcement path; it prevents no
  packet from being forwarded. The 10 s cadence is a design parameter, not a
  bound: detection costs an interval plus the command, and repair is unbounded
  while it keeps failing (the cap hands the problem back to the operator).
  Readiness reflects the **last** evaluation and the daemon looks once per interval,
  so for up to 10 s after a drift `/readyz` can still answer 200 from the previous,
  intact ruleset: detection costs an interval plus the command, which is what makes
  the 503 a report rather than a guard. Metrics: `goshisen_hook_present`,
  `goshisen_hook_reconcile_total{outcome}`.
  **One exception, recorded as R7**: the *startup* install replaces the table
  unconditionally — that is the migration path from pre-marker releases, and
  before its first read this binary cannot tell a legacy unmarked table (which it
  owns by convention) from a stranger's table of the same name. The runtime
  reconciler never writes a table it cannot prove is its own; gating startup needs
  a legacy-vs-foreign discriminator and is an open maintainer decision.
  States, investigations and the explicit non-guarantees:
  `docs/design/phase4-f1-contract.md`; the privileged regression suite is
  `tests/integration/hook_drift_test.go`.
- **Policy recovery is deny-first**: the durable active policy is
  authoritative. The configured `policy_file` decides only when the store is
  genuinely empty (first initialization); if the store is unusable —
  unreadable, corrupt or symlinked pointer/version file, a pointer missing
  while versions exist, invalid YAML, or a permission failure — the daemon
  enforces an **in-memory deny-all policy** (`default_action: DROP`, no
  rules). It never substitutes the configured file during recovery, never
  activates another stored version, and never infers a "last known good"
  from a version number. The store bytes are preserved (the unusable
  pointer is archived as `active.json.corrupt-<UTC>` before a replacement
  is written), the failure is logged and counted
  (`goshisen_policy_recovery_failures_total{kind="pointer"|"read"|"invalid"}`),
  `GET /v1/policy` reports the live policy plus a `recovery` block, and
  `/readyz` answers **503** until an explicit publish (API `POST /v1/policy`
  with `base_version: ""`, or SIGHUP) durably replaces it. Enforcement
  continues throughout: the queue keeps deciding packets with the deny-all
  policy. A restart cannot repair a broken store, so the 503 is an operator
  signal, not a restart trigger. See `docs/design/policy-recovery.md`.
- **Stateful IPv6**: on kernels whose `nfnetlink_queue` does not
  deliver conntrack attributes for IPv6, IPv6 packets arrive as INVALID
  and are dropped (fail-closed). Stateless IPv6 rules still work.
- **Boot window**: before the daemon starts (START=90, after firewall),
  only firewall4's own policy applies. During startup the hook is
  installed before the queue binds, so that sub-window is fail-closed.
- **SIGTERM / service stop**: the hook is intentionally left in place
  (fail-closed), so a stopped service blocks forwarding until the hook
  is removed (`goshisen hook cleanup`) or the service restarts. This is
  by design; see `docs/openwrt.md#recovery-lanwan-blocked` for the exact recovery
  commands.
- **uninstall**: `apk del goshisen` runs `hook cleanup` (prerm), so
  removal does not leave an orphaned queue rule that blocks forwarding.

### Security invariants (pinned by tests)

- `NFQA_CFG_F_FAIL_OPEN` never requested.
- Parser never panics on arbitrary input (`FuzzParse`, `FuzzParseAttrs`).
- The hook touches only the app-owned `inet goshisen` table; firewall4
  and other tables are never listed, flushed, or modified. Ownership is proven
  by marker comments, and a table holding anything without a known marker is
  reported (`/readyz` 503, `goshisen_hook_present 0`) and never written
  (`internal/hook/inspect_test.go`, `internal/app/hook_drift_test.go`).
- Metric label cardinality bounded; no addresses or flow IDs as labels.
- Recovery never widens: `internal/app/recovery_test.go` pins deny-first on
  every corruption class (and the privileged IPv4/IPv6 lab tests prove it
  with real packets); the store is byte-identical after recovery.

## Supported versions

Only the **latest release** is supported — currently `v0.3.1` (published 2026-12-09); see
[Releases](https://github.com/88kbleirad/GoShiSen-Enforce/releases). Security fixes ship in the next
release; **older releases are not back-ported**. No response-time (SLA) commitment is made.
