# Security Policy

## Project status

GoShiSen-Enforce is a lab firewall under active development (hardening/release). It implements policy enforcement over NFQUEUE with kernel-side conntrack state and nftables hooks, a localhost REST management API, and bounded-cardinality Prometheus metrics. It is **released**: the latest release is **v0.3.1** (2026-12-09; earlier releases go back to v0.1.0 — see [Releases](https://github.com/88kbleirad/GoShiSen-Enforce/releases)). It remains a lab/edge firewall under active development: validate it in your own environment before relying on it for production networks. Tests requiring root (privileged integration suite) are gated and never falsely reported as passing.

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainer, **not** via a public issue:

- Open a [private security advisory](https://github.com/88kbleirad/GoShiSen-Enforce/security/advisories/new) on GitHub, or
- contact the maintainer listed in `LICENSE` / the repository owner.

Include: affected version or commit, a description, reproduction steps, and the impact you believe it has. We aim to acknowledge reports within a few days.

## Scope notes for reviewers

- Run the daemon as root or with `CAP_NET_ADMIN`/`CAP_NET_RAW` in the intended network namespace. Hook writes target only `inet goshisen`. Offload disable has separate authority across tables.
- **Startup failure does not guarantee a drop.** A pre-write refusal exits before binding and leaves any existing hook in place. Without a hook, remaining rules decide forwarding. If binding fails after installation, surviving queue rules without listeners drop matching traffic.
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
- **Packets that reach the queue rule fail closed** on daemon stop,
  crash, missing listener or queue overflow. The backend never requests
  `NFQA_CFG_F_FAIL_OPEN` and the queue rule never uses `bypass`.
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
  without providing a packet verdict. The `readiness` mode keeps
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
- **Hook ownership** in builds with the [R7 checks](docs/design/phase4-f1-contract.md)
  requires a complete ruleset listing and recognized chain and rule markers
  in their supported roles, or the exact marked OpenWrt guard. Empty, mixed,
  unknown and unmarked tables are conflicts, including v0.3.1 and legacy
  drop guards. Startup checks before automatic offload changes and again
  immediately before installation. Automatic offload disable excludes a
  conflicting target even at runtime. `allow_bypass` cannot override ownership.
  A conflict or unverifiable read withholds the hook write. Follow the
  [offline migration procedure](docs/installation.md#upgrade) only after
  establishing provenance and arranging independent forwarding protection.
- **Exclusive administration is required.** Reserve the table for one daemon
  per network namespace. The daemon and cleanup share a nonblocking exclusive
  lock. Independent tools can copy markers or change the table. Exclusive
  creation rejects a competing creator. Strict deletion by handle rejects a
  replacement with a different handle. An in-place edit between the last
  inspection and deletion can retain the handle and be lost. The CLI batch
  has no ruleset generation precondition. If you cannot exclude other writers,
  keep automatic replacement offline.
- **Hook drift** is checked every 10 s with `nft -a list ruleset`. Absence
  or drift with valid markers permits atomic repair and fresh verification.
  Failed verification after installation allows serving surviving queues
  with hook readiness down. Conflicts and unreadable listings also hold
  `/readyz` at 503 and `goshisen_hook_present` at 0 while running. Readiness
  reflects the last observation. No deadline for detection or repair is
  guaranteed. Without queue rules a surviving `forward-all` chain can still
  drop traffic while `openwrt` can pass traffic accepted by fw4. See
  [Hook drift](docs/user-guide.md#hook-drift) for limits and recovery.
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
- **OpenWrt boot and stop.** When enabled, S12 uses `goshisen hook guard`
  to create a marked drop guard on proven absence. A failed guard gives no
  forwarding assurance. S90 replaces a verified guard atomically. Stop leaves
  the table installed. Wait for exit before `goshisen hook cleanup`. Removal
  can leave a blocking table after refusal. Inspect the result and follow
  [OpenWrt recovery](docs/openwrt.md#recovery-lanwan-blocked).

### Security invariants

- `NFQA_CFG_F_FAIL_OPEN` never requested.
- Parser never panics on arbitrary input (`FuzzParse`, `FuzzParseAttrs`).
- Hook inspection reads the whole ruleset. Hook transactions never flush
  unrelated state or delete by name. The separate `offload_policy=enforce`
  option can remove offload rules and flowtables even in `inet fw4`.
- Metric label cardinality bounded; no addresses or flow IDs as labels.
- Recovery never widens: `internal/app/recovery_test.go` pins deny-first on
  every corruption class (and the privileged IPv4/IPv6 lab tests prove it
  with real packets); the store is byte-identical after recovery.

## Supported versions

Only the **latest release** is supported — currently `v0.3.1` (published 2026-12-09); see
[Releases](https://github.com/88kbleirad/GoShiSen-Enforce/releases). Security fixes ship in the next
release; **older releases are not back-ported**. No response-time (SLA) commitment is made.
