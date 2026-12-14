# GoShiSen-Enforce Architecture

Status: **hardening/release (implementation current).** This document is the normative design for the MVP and is kept in sync with the implementation; where the design and code differ, the code wins and this document is updated.

Target: a **Linux lab firewall** filtering **IPv4 and IPv6 TCP/UDP forwarding** traffic. A **Go policy engine** evaluates packets delivered via **NFQUEUE**; the **kernel conntrack** subsystem owns connection tracking; **nftables** owns packet hooks (and future NAT). All non-TCP/UDP forwarded traffic is dropped by the kernel hook's default policy (default `forward-all` scope; the OpenWrt scope only queues traffic firewall4 already forwards).

---

## 1. System overview

```mermaid
flowchart LR
    subgraph fw["Firewall netns (GoShiSen)"]
        A["eth0 (client-facing)"] --> F["nftables table inet goshisen<br/>chain forward (priority filter, policy drop)"]
        B["eth1 (server-facing)"] --> F
        F -->|"meta l4proto {tcp,udp}"| Q["NFQUEUE queue 0"]
        Q -->|"netlink (NETLINK_NETFILTER) + NFQA_CT / NFQA_CT_INFO"| D["Go daemon (goshisen)"]
        K["kernel conntrack"] -.->|"NFQA_CT / NFQA_CT_INFO per packet"| D
        D --> E["policy engine"]
        P["policy YAML (loaded at start, atomic reload)"] --> E
        E -->|"verdict: ACCEPT | DROP"| Q
        Q -->|"NF_ACCEPT"| OUT["post-forward: route onward"]
        Q -->|"NF_DROP"| DROP["packet discarded"]
    end
```

Sequence per packet:

1. A packet arrives in the firewall netns on an `eth` veth and is destined for the other side (forwarding path).
2. conntrack sees it first (loads `nf_defrag_ipv4`, then assigns/updates the connection entry, resolving `ct state`).
3. The nftables `forward` chain (table `inet goshisen`) matches TCP/UDP and sends the packet to NFQUEUE: IPv4 to queue `N` (default 0), IPv6 to queue `N+1` (`meta nfproto ipv4|ipv6 meta l4proto { tcp, udp } counter queue to N`; `queue to N` is the nft ≥ 1.1 syntax, see §2.1). In the default `forward-all` scope the chain policy is `drop`, so anything not queued is dropped by the kernel; in the OpenWrt scope the chain runs at priority 1 with `policy accept`, after firewall4's forward chain, so only traffic firewall4 already accepted is queued and nothing else is affected.
4. The daemon reads the queued packet (netlink `nfnetlink_queue`), parses the IPv4 + TCP/UDP headers, and reads the kernel's conntrack metadata attached to the packet (`NFQA_CT_INFO` state/direction bits, `NFQA_CT` tuple/TCP-protoinfo).
5. The backend maps that metadata to engine state/direction (`applyCTInfo`): NEW/ESTABLISHED/RELATED/INVALID and original/reply. The engine also tracks which connections the policy accepted (the `King` accepted-set).
6. The policy engine evaluates rules in order (first match wins) using the packet's real fields plus state/direction signals.
7. The engine writes the verdict back through the same NFQUEUE socket: `NF_ACCEPT` or `NF_DROP`.
8. The kernel resumes the packet after the hook: ACCEPT → routing/post-processing; DROP → discard. The verdict is authoritative; the nftables chain never re-evaluates the queued packet.

---

## 2. Components

| Component | Responsibility | Location |
| --- | --- | --- |
| nftables hook | one `inet goshisen` table: FORWARD hook, queue TCP/UDP (IPv4 → queue `N`, IPv6 → `N+1`), NAT chains; `policy drop` in the default scope, `policy accept` at priority 1 (after firewall4) in the OpenWrt scope | `internal/hook` (provisioned via the `nft` binary; one atomic `nft -f` transaction) |
| NFQUEUE transport | bind queue `N` (AF_INET) and `N+1` (AF_INET6), read packets, write verdicts, attach CT metadata | `internal/packet/capture.go` over `github.com/mdlayher/netlink` (pure Go netlink) |
| Packet parser | IPv4 header, TCP/UDP headers, options, truncation, fragment handling | `internal/packet/parser.go` (hand-rolled; no gopacket) |
| Kernel conntrack metadata | per-packet state/direction (NFQA_CT_INFO) + tuple/TCP state (NFQA_CT) | kernel; mapped in `internal/packet/capture.go` (`applyCTInfo`) — no userspace conntrack mirror/event subscription |
| Policy engine | YAML validation, rule list, first-match evaluation, default DROP, accepted-set | `internal/policy/` |
| Runtime | load/reload, health counters, queue stats, readiness, fail-closed guarantee | `internal/app/`, `cmd/goshisen/main.go` |

### 2.1 nftables ruleset (canonical form)

```console
table inet goshisen {
    chain forward {
        comment "goshisen:marker-v1"
        type filter hook forward priority filter; policy drop;
        ct state { new, established, related, invalid, untracked } counter comment "goshisen:ct-v1"
        meta nfproto ipv4 meta l4proto { tcp, udp } counter queue to 0 comment "goshisen:queue-v4-v1"
        meta nfproto ipv6 meta l4proto { tcp, udp } counter queue to 1 comment "goshisen:queue-v6-v1"
    }
}
```

(`queue to N` with the configured `queue_num`; the OpenWrt scope uses `priority 1; policy accept` and never creates NAT chains. `internal/hook.Build` renders the exact text.)

Design notes:

- **Family `inet`**: one table carries both address families, and each family has its own queue: IPv4 to `queue_num` (default 0), IPv6 to `queue_num+1`. The daemon binds one queue instance per family (AF_INET on `queue_num`, AF_INET6 on `queue_num+1`) because nfnetlink_queue rejects a second bind of the same queue number; `meta nfproto` keeps the two families apart.
- **`queue to N`**: the legacy `queue num N` form fails to install on nft ≥ 1.1 ("Could not process rule"), leaving the table without a queue rule (Debian 12+/OpenWrt 25.12 ship nft 1.1.x), so the generated ruleset uses `queue to N`.
- **Chain policy `drop`**: everything that is not TCP/UDP (ICMP, IGMP, GRE, …) is dropped without consulting userspace. This realizes default-DROP for the *kernel* side; the engine implements default-DROP for the *policy* side (see §5.4). In the OpenWrt scope the policy is `accept`, because firewall4's own chain (priority 0) already drops what it does not forward.
- The queue rules are the only user-visible hooks. NAT adds `dstnat`/`srcnat` chains in the same table — see §8.2.
- Lab diagnostics (ping between client/server) require an explicit `ip protocol icmp accept` rule in the lab fixture only; it is not part of the product policy and is not a supported matcher in the MVP.

### 2.2 Hook ownership and atomic writes

Reserve `inet goshisen` for one administrative writer per network namespace.
The daemon and cleanup use a nonblocking exclusive namespace lock. The lock
cannot exclude independent writers. A privileged writer can copy markers or
edit the table in place between inspection and deletion. Such edits retain
the handle and can be lost. No ruleset generation precondition closes this gap.

Use a complete, unambiguous `nft -a list ruleset` in the target namespace.
An existing table needs a nonzero table handle and at least one recognized
chain marked `goshisen:marker-v1`. Require supported markers on all objects
in their proper context. Only `ct`, `queue-v4` and `queue-v6` belong in
`forward`, `dnat` in `dstnat` and `masq` in `srcnat`. Missing expected
objects can indicate repairable drift. Empty, mixed, unmarked or unsupported
content and failed inspections withhold authorization. The sole additional
shape is the OpenWrt `goshisen:boot-v1` guard on a single rule-free `forward`
filter chain at priority 0 with policy drop and no other objects.

Check ownership before startup offload changes and revalidate the operation,
state and identity immediately before writing. Discard stale plans. Submit
one atomic `nft -f /dev/stdin` batch according to the last verified observation.

- On absence begin with `create table inet goshisen` and include the complete
  definition. Exclusive creation rejects competing creates. S12 uses
  `goshisen hook guard` only to create a missing guard and leaves existing
  tables untouched.
- For a verified replacement begin with `delete table inet handle H`, then
  exclusively create and define the table in the same batch. A changed handle
  invalidates deletion. Never fall back to deletion by name. Refresh even an
  intact table at startup because runtime checks omit some NAT values.
- After shutdown, `goshisen hook cleanup` accepts confirmed absence or deletes
  only the verified instance by handle. Unmarked tables require
  [offline migration](../installation.md#upgrade).

Kernel rejection rolls back the batch. Reinspect after uncertain completion.
Hook writes preserve unrelated tables and never restore them after a flush.
Separately, `offload_policy=enforce` may delete flow rules and flowtables
across tables including `inet fw4`, excluding a conflicting target.
`allow_bypass` cannot override ownership. See [F1 §13](phase4-f1-contract.md).

---

## 3. Packet flow details

### 3.1 Hook → NFQUEUE

- Only the **FORWARD** hook is used. Input/output filtering (host-local traffic in the firewall ns) is out of scope.
- Two queue instances are bound, one per family: `queue_num` (default 0) for IPv4 and `queue_num+1` for IPv6 — nfnetlink_queue refuses a second bind of the same queue number from one process, and each family needs its own socket for its conntrack attributes. Multiqueue/`queue-balance` is a later optimization (out of scope).
- Default queue maxlen 1024 packets (min 0, max 65536). The daemon sets it at bind time.

### 3.2 NFQUEUE message contents used

| Netlink attribute | Use |
| --- | --- |
| `NFQA_PACKET_HDR` | packet id, hook, hw ifindex |
| `NFQA_PAYLOAD` | raw packet bytes (IPv4 from IP header) |
| `NFQA_CT_INFO` / `NFQA_CT` | kernel conntrack state/direction bits and tuple/TCP-protoinfo (requested via `NFQA_CFG_F_CONNTRACK`) |
| `NFQA_CFG_*` | bind/config; `NFQA_CFG_F_GSO` is **not** set (GSO offload out of scope); `NFQA_CFG_F_FAIL_OPEN` is **never** set (fail-closed) |

### 3.3 Verdicts

| Engine decision | NFQUEUE verdict | Kernel effect |
| --- | --- | --- |
| ACCEPT | `NF_ACCEPT` (1) | packet continues after the FORWARD hook |
| DROP | `NF_DROP` (0) | packet discarded |
| (future) REJECT | n/a | implemented later as an nftables `reject` rule, not through NFQUEUE |

Every queued packet gets exactly one verdict *attempt*. A send the kernel
rejects is counted separately (`goshisen_backend_errors_total{kind="send"}`,
plus `packet.Counters.VerdictsSent` for delivered verdicts and
`SendErrors` for failed ones) and is never retried: the kernel holds the
packet and drops it on queue overflow or socket close — fail-closed, never
an implicit ACCEPT.

---

## 4. Policy schema (YAML)

Loaded from a single policy file at startup; validated strictly (unknown fields are errors). Documented syntax:

```yaml
version: 1                 # schema version; required
default_action: DROP       # optional; allowed: ACCEPT | DROP (default DROP)
rules:
  - id: drop-invalid
    action: DROP
    state: [INVALID]
    description: "Discard corrupted/untracked packets"

  - id: allow-established
    action: ACCEPT
    state: [ESTABLISHED, RELATED]
    description: "Reply traffic for accepted connections"

  - id: allow-dns-out
    action: ACCEPT
    protocol: udp
    dst: 10.0.0.53
    dst_port: 53
    state: [NEW]

  - id: allow-ssh
    action: ACCEPT
    protocol: tcp
    dst_port: 22
    src: 10.0.0.0/24
    state: [NEW]
```

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `id` | string | yes | unique across the ruleset; used in logs/metrics |
| `action` | string | yes | `ACCEPT` \| `DROP` |
| `protocol` | string | no (default `any`) | `tcp` \| `udp` \| `any` |
| `src` | string | no (default `any`) | IPv4 CIDR (`a.b.c.d/n`), bare address (host, /32), or `any` |
| `dst` | string | no (default `any`) | IPv4 CIDR or `any`; same forms as `src` |
| `src_port` | string | no | single port, or inclusive range `lo:hi`; only valid with `protocol: tcp\|udp` |
| `dst_port` | string | no | same as `src_port` |
| `state` | list of string | no | `NEW`, `ESTABLISHED`, `RELATED`, `INVALID`; default: all states. ESTABLISHED/RELATED matches require the connection to have been accepted |
| `in_iface` / `out_iface` | string | — | **reserved**: recognized but rejected; not yet implemented |
| `log` | bool | no (default `false`) | emit one audit line per matched **flow** (first packet of each 5-tuple, both directions), bounded to ~4096 flows / 5 min per rule |
| `description` | string | no | free text |

Status: all implemented matchers (`id`, `action`, `protocol`, `src`, `dst`, `src_port`, `dst_port`, `state`, `log`, `description`) are live in `internal/policy`. `in_iface`/`out_iface` remain reserved and rejected until their owning phase.

### 4.1 Validation (invalid configuration)

- `version` must be `1`; anything else → startup failure.
- Unknown fields → startup failure (strict decoding, `yaml.v3` KnownFields).
- `action` outside `{ACCEPT, DROP}` → startup failure.
- Ports given while `protocol` is neither `tcp` nor `udp` → startup failure.
- Malformed CIDR (bad prefix length 0–32, bad address, non-IPv4) → startup failure.
- `src_port`/`dst_port` outside 1–65535 or range `lo > hi` → startup failure.
- Duplicate `id` → startup failure.
- Invalid `state` values (not new/established/related/invalid) → startup failure.
- `in_iface`/`out_iface` are reserved; they fail compilation with a targeted message until their owning phase lands.
- Missing `rules` key is allowed (an empty ruleset + `default_action` is valid: everything drops).
- The daemon starts **only after** the policy validates; a failed reload keeps the previous valid policy in place (see §6.6).

---

## 5. Engine semantics

### 5.1 Rule ordering and first-match

Rules are a **flat, ordered list**. Evaluation walks top to bottom; the **first rule that matches decides** (ACCEPT or DROP). There is no rule aggregation, no merging, no implicit reordering. Later rules are reached only if no earlier rule matched.

### 5.2 Default DROP

If no rule matches, the verdict is the `default_action` (default `DROP`). There is no implicit last-rule; the policy only ever *narrows* what is allowed. This holds for:

- unqueued L4 protocols (kernel chain policy drop, §2.1),
- traffic with no matching rule (engine default DROP),
- malformed/unparseable packets (engine default DROP, §6.2),
- queue overflow / daemon-down conditions (fail-closed, §6.5).

### 5.3 Address semantics

- `src`/`dst` refer to the **packet's actual IP addresses as seen at the FORWARD hook**. With NAT enabled (§8.2): `dst` is post-DNAT (DNAT runs in prerouting, before FORWARD); `src` is pre-MASQUERADE (MASQUERADE runs in postrouting, after FORWARD).
- Both are **networks** (CIDR), not host lists. `any` ≡ `0.0.0.0/0`.
- Matching is a prefix/subnet membership test on the parsed IPv4 header.
- There are no wildcard octets (`10.0.*.*` is invalid); use CIDR.
- NAT address semantics are documented in §8.2; policy must express `dst`/`dst_port` in internal (post-DNAT) terms.

### 5.4 Port semantics

- `src_port`/`dst_port` match the packet's L4 source/destination ports.
- They are only valid for `tcp`/`udp`; `protocol: any` with a port matcher is a parse error.
- Ports are inclusive ranges; a single value is `n:n`.
- Port matchers have no meaning for the TCP flags; port matching is applied to TCP and UDP alike.
- A rule with neither protocol nor ports matches any TCP/UDP packet; once TCP/UDP is queued, all queued packets are TCP/UDP, so a bare `state` rule (e.g. `allow-established`) covers both.

### 5.5 Connection state vs packet direction

These are **different axes** and are both computed per packet, then fed to rule matching:

| Axis | Values | Meaning | Source |
| --- | --- | --- | --- |
| State | `NEW` | first packet of a connection (for TCP: SYN not part of an existing entry; for UDP: no entry yet) | kernel conntrack (`NFQA_CT_INFO`) |
| State | `ESTABLISHED` | connection already tracked with traffic in both directions | kernel conntrack |
| State | `RELATED` | packet belongs to an auxiliary connection of an existing one (ICMP errors, FTP-data, …) | kernel conntrack |
| State | `INVALID` | no conntrack state (e.g. late fragment, bad checksum, unanswerable tuple) | kernel conntrack (absent attrs) |
| Direction | `original` | packet travels the same way as the packet that created the entry | `NFQA_CT_INFO` `IP_CT_IS_REPLY` bit |
| Direction | `reply` | packet travels the opposite way (the tuple is seen reversed) | `NFQA_CT_INFO` `IP_CT_IS_REPLY` bit |
| Accepted | `accepted` | the connection's initiating packet was ACCEPTed by policy | engine's accepted-set (`King`) |

- **State and direction come from the kernel** — the backend requests `NFQA_CFG_F_CONNTRACK`, which makes the kernel attach `NFQA_CT` (tuple + TCP protoinfo state) and `NFQA_CT_INFO` (state + direction) to every queued packet. **No TCP conntrack is reimplemented in Go.**
- The engine's accepted-set records 5-tuples of NEW-original packets the policy accepted. `Process` stamps the packet's `accepted` flag, so **an ESTABLISHED match succeeds only if the connection was accepted** — the five-tuple alone is never proof that a TCP connection is established (prevents reply-smuggling).
- The recommended pattern is `allow-established` (`state: [ESTABLISHED, RELATED]`, `action: ACCEPT`); `NEW` must be allowed per service.
- TCP handshake states arrive via `CTA_PROTOINFO_TCP_STATE` (SYN_SENT … ESTABLISHED … CLOSE). The engine does not gate on them independently of conntrack's NEW/ESTABLISHED classification.
- **ICMP RELATED limitation:** the hook only queues TCP/UDP (`meta l4proto { tcp, udp }`); ICMP error packets are dropped by the chain policy before userspace. Consequently **ICMP-error RELATED traffic is not observable by the engine** — `RELATED` in practice only covers queued auxiliary flows. This is a documented limitation of the MVP (requirements: IPv4 TCP/UDP).

### 5.6 Evaluation order (per packet)

1. Parse IPv4 header; reject non-IPv4/truncated (→ default DROP).
2. Read the kernel's `NFQA_CT_INFO` (state/direction) and `NFQA_CT` (tuple/TCP protoinfo) attributes; map to engine state/direction. Untracked (no CT attrs) → INVALID (a NEW original-direction packet with no attrs is left stateless so stateless rules can still accept it).
3. For each rule, test protocol, src/dst prefix, ports, state set, in order; first full match yields the verdict.
4. No match → `default_action`.
5. If verdict is ACCEPT and state is NEW, mark the connection `accepted` (the `King` accepted-set). DROP never alters `accepted`.

---

## 6. Failure and edge-case behavior

### 6.1 Invalid configuration
See §4.1. Policy load failures abort startup or keep the previous policy on reload; the daemon never runs with a partially applied policy.

### 6.2 Fragments
- Because conntrack is enabled for the table, the kernel loads `nf_defrag_ipv4`; fragments are **reassembled before** the conntrack lookup and before the FORWARD hook. The queue therefore normally sees whole packets.
- Defense in depth: the parser still handles fragmentable/malformed input without panicking — truncated headers, missing L4 header, zero-length payload, invalid lengths → default DROP.
- If a fragment ever reaches the engine (e.g. defrag unavailable), non-initial fragments are DROPped (no L4 header to match); an initial fragment with a complete L4 header is evaluated normally.

### 6.3 Unsupported protocols
- IPv6 TCP/UDP: queued on `queue_num+1` and decided by policy like IPv4 (the two queue rules are in the `inet` table). IPv6 traffic that is not TCP/UDP is not queued and is dropped by the chain policy.
  - Residual gap: on kernels whose nfnetlink_queue does not deliver conntrack attributes for IPv6, IPv6 packets arrive as INVALID and are dropped (fail-closed).
- Non-TCP/UDP IPv4 (ICMP, IGMP, GRE, ESP, …): never queued → kernel policy drop.
- TCP/UDP with unparseable headers: default DROP (§6.2).

### 6.4 Queue overflow
- The kernel drops packets when the queue (`queue_num`, and `queue_num+1` for IPv6) is full (maxlen, default 1024) and no verdict has been issued; these packets are **not** re-queued. Because the chain policy is `drop` (default scope), overflow is consistent with default DROP (no bypass). The backend never sets `NFQA_CFG_F_FAIL_OPEN` — overflow can never ACCEPT a packet.
- The daemon samples the kernel's per-queue stats (`/proc/net/netfilter/nfnetlink_queue`; `queue_dropped` = queue-full drops, `queue_user_dropped` = unicast failures) once per second and records `goshisen_queue_overflow_total{cause="kernel_drop"|"user_drop"}` for **every queue it binds** — `queue_num` (IPv4) and `queue_num+1` (IPv6) — each against its own baseline, plus a rate-limited warning naming both causes. A queue that is not listed in the proc file is not an error (unbound, or unbound again): its baseline is dropped, and a later reappearance starts from a fresh baseline, so a re-bound queue can neither fabricate nor double-count a delta, and an unrelated queue number is ignored. Overflow is a signal to increase `queue_maxlen` or speed up verdicts, not a correctness issue.
- **Monitoring is independent of enforcement.** If the proc file cannot be read, the watcher retries with a bounded backoff (1 s doubling to 30 s), records `goshisen_queue_stats_read_errors_total{phase="initial"|"poll"}`, sets `goshisen_queue_stats_available` to 0, and logs at most one WARN per 30 s. The queue keeps deciding packets and readiness is unaffected. The per-queue baselines are dropped across the gap, so drops that happened while the file was unreadable are undercounted rather than fabricated, and the first readable sample is a new baseline. "No drops" and "not measuring" are therefore distinguishable from the metrics alone.

### 6.5 Process crashes and fail-closed
- If the daemon dies, the queue is unbound; the nftables rule makes the kernel drop the traffic (no verdict source). This is **fail-closed**: a crashed firewall stops traffic rather than passing it.
- The daemon restarts under a supervisor (systemd unit — `deployments/systemd/goshisen.service` — or the lab's `scripts/supervisor.sh` restart loop). On restart it reinstalls the hook (atomic) and rebinds its queues (`queue_num` and `queue_num+1`); the durable active policy is authoritative, and the configured `policy_file` is used only when the store is genuinely empty. If the store is unusable (unreadable, corrupt/symlinked pointer or version, a pointer missing while versions exist, invalid YAML, permission failure) the daemon enforces an in-memory **deny-all** recovery policy, logs one ERROR naming the unusable version/pointer, increments `goshisen_policy_recovery_failures_total{kind="pointer"|"read"|"invalid"}`, preserves the unusable pointer, and reports `/readyz` 503 until an explicit publish replaces it. It never substitutes the configured file during recovery: the store's bytes are the authority and corruption cannot widen permissions (`docs/design/policy-recovery.md`). No userspace connection state survives a restart; the kernel's conntrack entries remain authoritative (they are NOT cleared by a daemon restart) and `NEW` connections are re-accepted by policy.
- A backend socket that gives up (a family's netlink socket failing repeatedly) makes the backend return an error, which stops the daemon and lets the supervisor restart it — readiness stops claiming an intact enforcement path instead of leaving one family's queued packets unverdicted.
- Startup refusal exits nonzero before binding. A successful installation followed by failed verification permits binding with hook readiness down. Only a fresh intact observation restores it.
- Every 10 s the offload watcher also checks the hook. Keep intact tables. Repair absence or authorized drift under §2.2. Conflicts and unverifiable reads withhold hook writes. Pre-write refusals do not count as attempts. Repairs back off to 300 s and suspend after 20 consecutive failures. Commands time out after 5 s. Shutdown cancels and joins the watcher.
- `GET /readyz` requires a live backend, offload admission, no active policy recovery failure and a last intact hook observation. Each component has one owner. Shutdown clears readiness. While running, a 503 leaves policy decisions in effect for received packets. The API and metrics listeners are best-effort. After exit there is no persistent 503.
- A stale 200 is possible. Detection and repair do not prevent gaps. Without the hook, remaining rules decide forwarding. With a queue rule missing, a surviving `forward-all` policy can drop traffic while `openwrt` can pass fw4-accepted traffic.

### 6.6 Policy reloads
- Reload trigger: `SIGHUP` (the daemon reloads the policy file) and the REST API's versioned apply/activate endpoints (atomic, CAS-guarded).
- The new policy is parsed and validated fully **before** switching; on any error the old policy stays active and the reload is logged/rejected.
- A publish follows a strict order, so a policy is never applied half-way:
  1. serialize with the process-wide policy-mutation lock (one `sync.Mutex` shared by the daemon's SIGHUP path and the REST API),
  2. compile/validate the new policy, then compute the next version from the durable store,
  3. write the policy file (immutable version file, fsync'd) and then the active pointer (fsync'd) — the pointer is only moved after the bytes it names are durable, so a crash can never leave a pointer to a missing or torn file (it can leave a written-but-never-activated version file, which `NextVersion` skips past),
  4. only after the store is durable, swap the in-memory snapshot (`King.Replace`) and record the success metric.
  Any failure before step 4 leaves both the durable store and the live ruleset on the previous policy. If the daemon dies mid-publish (after the write, before activation), restart recovery reads the *active* pointer, so the torn version never becomes active.
- Switch is atomic: the engine swaps an immutable pointer to the compiled rule list. Packets in flight are evaluated against the snapshot they started with; new packets see the new list.
- The `King` accepted-set is **not** cleared by reload (accepted connections survive policy swaps).
- A reload that changes ports/addresses affects only new decisions; already-accepted connections continue under ESTABLISHED/RELATED rules until they expire (kernel timeouts/events).
- Outcome observability: `goshisen_policy_updates_total{outcome="success"|"failure"|"conflict"}` records every publish attempt; `goshisen_policy_recovery_failures_total{kind="pointer"|"read"|"invalid"}` records startup recovery failures; `goshisen_active_policy_version` tracks the active version. SIGHUP reloads are logged with their source (`sighup`) and version.

---

## 7. Lab environment (isolated network namespaces)

### 7.1 Topology

```mermaid
flowchart LR
    subgraph fw["netns gsh_fw"]
        fw0["gsh-fw0 (client-facing)"] --> FORWARD
        fw1["gsh-fw1 (server-facing)"] --> FORWARD
        FORWARD["nftables table gsh_lab / goshisen\n(forward hook)"] --> DAEMON["goshisen daemon"]
        DAEMON --> API["REST API + metrics\n(127.0.0.1 inside netns)"]
    end
    subgraph client["netns gsh_client"]
        c0["gsh-c0"]
    end
    subgraph server["netns gsh_server"]
        s0["gsh-s0"]
    end
    fw0 <--> c0
    fw1 <--> s0
```

- Three namespaces: `gsh_fw` (firewall + daemon), `gsh_client`, `gsh_server`. The lab script (`scripts/lab.sh`) creates them with `gsh_`-prefixed veth pairs and the forward-hook rule in the router namespace only.
- The firewall forwards between `client` and `server` only. Host traffic never enters the FORWARD hook.
- API/metrics bind to loopback inside `gsh_fw`; reach them from the host via `ip netns exec gsh_fw ...`.

### 7.2 Reliable setup/cleanup

- `scripts/lab.sh` (implemented) with `set -euo pipefail` and **unique resource prefixes** (`gsh_` namespaces, `gsh-fw*` veths): `up` creates, `down` tears down, `status` inspects. Runs only as root; refuses otherwise with a clear message.
- Only the router namespace `gsh_fw` ever receives nftables rules (the hook's table `inet goshisen`); the host firewall is never listed, flushed, or modified.
- The daemon is started inside `gsh_fw` (`ip netns exec gsh_fw goshisen --config …`), so the hook is created in that namespace at startup; namespace teardown removes all firewall state with it.
- Verification aids: the integration suite uses `tests/integration/probe` (a small Go binary: TCP/UDP listeners and connect probes), so `nc`/`socat` are not required.

---

## 8. Libraries and compatibility risks

| Library | Purpose | Status / note |
| --- | --- | --- |
| `github.com/mdlayher/netlink` | low-level netlink; the NFQUEUE backend's only external dependency | pinned v1.11.2; pure Go |
| `gopkg.in/yaml.v3` | policy/config parsing (strict decode) | stable; `KnownFields(true)` for strictness |
| — (hand-rolled parser) | IPv4/TCP/UDP header parsing | no dependency; ~170 LOC; unit-tested incl. fuzz (`FuzzParse`); chosen over gopacket (heavy dep, more surface) |
| `nft` binary | nftables ruleset provisioning (hook install/verify/cleanup) | `internal/hook`; one atomic `nft -f` transaction per install; no nftables Go library |
| kernel modules | `nf_tables`, `nfnetlink_queue`, `nf_conntrack`, `nf_defrag_ipv4` | required at runtime; absence surfaces as a clear startup error (`nft` cache init / netlink dial failures) |

Kernel/Go floor: Linux ≥ 5.6 (nf_tables per-netns queue semantics), Go ≥ 1.26 (go.mod `go 1.26.0`; pinned toolchain go1.27.5). The lab host must run a kernel with these modules loadable (or built-in). No build-time cgo dependency.

### 8.1 Dependency checklist for acceptance
- `go build ./...` succeeds from a clean checkout (no cgo).
- Version pins in go.mod are explicit; `go mod verify` passes.
- The daemon refuses to start with a clear message if any kernel module is missing (probe at startup).

### 8.2 NAT (implemented)

NAT is implemented **entirely in the kernel** via nftables chains in the app-owned table `inet goshisen` — addresses/checksums are never rewritten in Go:

| Chain | Hook | Purpose |
| --- | --- | --- |
| `dstnat` | prerouting | DNAT (`dnat to`), ordered rules, protocol/addr/port match |
| `srcnat` | postrouting | MASQUERADE (`oifname … masquerade`) |

**What policy evaluation sees (per hook):**

- **DNAT (prerouting) runs before FORWARD.** The engine sees the **post-DNAT destination** (internal `target_ip:target_port`). Policy must express `dst`/`dst_port` in internal terms; rules matching the public IP would never match. The integration test `TestNATWithFiltering` proves exactly this.
- **MASQUERADE (postrouting) runs after FORWARD.** The engine sees the **pre-MASQUERADE source** (the client's real address), never the rewritten egress address. Integration test `TestNATMasquerade` proves the server sees the masqueraded source.
- Return traffic: conntrack un-NATs replies; `ESTABLISHED`/`RELATED` policy handles them normally.
- Filter and NAT share the guarded transaction in §2.2. Removing the verified table removes both.

---

## 9. Phase overview

Implementation phases (full acceptance criteria in `mvp-scope.md` §5):

| Phase | Status | Deliverable |
| --- | --- | --- |
| 1 | **done** | Project foundation: Go module, CLI (`--help`/`--version`/`--config`), configuration precedence, structured logging, signals, graceful shutdown, validation command, Makefile gate, CI |
| 2 | **done** | Policy engine: YAML compile (strict), snapshot immutability + atomic replace, first-match evaluation, default DROP, offline `policy validate` / `policy simulate` commands |
| 3 | **done** | Real packet enforcement: direct NFQUEUE backend (netlink), panic-free IPv4 TCP/UDP parser, nftables hook (`internal/hook`), netns lab (`scripts/lab.sh`), integration suite (gated on root), fuzz tests |
| 4 | **done** | Stateful filtering: CONNTRACK metadata from the kernel (`NFQA_CT`/`NFQA_CT_INFO`), `state` matcher, direction + accepted-set semantics, SIGHUP reload, state integration tests; ICMP RELATED limitation documented |
| 5 | **done** | REST API + metrics: localhost-bound API with bearer auth and version CAS, durable versioned policy store with restart recovery, audit logging, bounded-cardinality Prometheus metrics, liveness/readiness |
| 6 | **done** | NAT + packaging: kernel DNAT/MASQUERADE in app-owned table (atomic `nft -f` transaction, docs rollback), pre/post-NAT semantics documented, NAT integration tests, multi-stage Dockerfile (no privileged mode) |
| 7 | in progress | Hardening & release: queue-overflow monitoring + counters, crash/restart hardening + readiness gating, supervisor examples (systemd/lab loop), dependency pins, docs closure, final acceptance run |
| 8–13 | done (repo history) | OpenWrt packaging + procd lifecycle, IPv6 enforcement (inet hook), release build reproducibility (static archives, SBOM, checksums), flow-offload detection/warn — evidence in `docs/release/` |
| 14 | done | Flow-offload policy (`offload_policy`: `warn`/`refuse`/`readiness`) — opt-in non-silent control of the established-flow enforcement gap (Issue #6) |
| 15 | done | Atomic policy publish: unified SIGHUP/API publish pipeline (compile → durable store → king swap under one lock), outcome metrics, `policy dry-run` preview, fail-closed mid-publish recovery |
| 16 | done | Performance: zero-allocation accepted-set key (packed 5-tuple struct, no `fmt`/string), compact `Rule` (state bitmask, value ports), single-lock allocation-free packet metrics (fixed enum-indexed arrays), pooled verdict buffer, inlined attribute parse; benchmark suite + baseline/profile/optimize evidence in `docs/design/performance.md` (−70–99% on stateful/pipeline paths, −82% p95/p99, 0 allocs/packet) |
| 17 | done | Offload detect + disable: state machine (disabled/enabled/failed/unknown), `offload_policy=enforce` fail-closed disable (verified), `offload status/disable` CLI, `allow_bypass` diagnostic escape hatch, metrics (`goshisen_flow_offload_state`, disable outcome counters) — `docs/design/offload-disable.md` |
| 18 | done | Flowtable bypass observability: `offload observe` read-only measurement (timestamp/state/per-flowtable hit counters/confidence), `goshisen_flowtable_hits_packets` + `_available` metrics, counter reset/wraparound handling, absent/zero-hit/positive/unknown state model — `docs/design/offload-observability.md` |

Config-file keys currently recognized: `interface`, `policy_file`, `log_level`, `log_json`, `api_host`, `api_port`, `api_token`, `metrics_port`, `policy_dir`, `queue_maxlen`, `offload_policy`, `allow_bypass`, `hook_scope`, `nat` (see `internal/config`). The policy YAML schema in §4 is a separate file format, implemented by `internal/policy` and wired into the packet path.

## 10. Open questions (tracked, not blocking)
- Whether the kernel's conntrack `ct_event` subscription (or a periodic `/proc/net/nf_conntrack` dump) is needed for "accepted-set expiry" or metrics in a later phase; the current accepted-set grows until daemon restart (bounded per connection, acceptable for the lab).
- Queue maxlen default (1024) may need tuning for the lab's throughput; the overflow counters (`goshisen_queue_overflow_total`) will inform this.
