# IPv6

An index of where IPv6 enforcement is implemented and documented. It adds no new claims: every
statement below links to text that already exists, or to the code.

## Summary (from the existing documentation)

IPv6 forwarded TCP/UDP is queued on its own queue (`queue_num + 1`) and decided by the same policy
engine as IPv4 — "Attempt to evade the policy via IPv6: IPv6 is queued on a dedicated queue; no
family bypass exists" (`SECURITY.md`, *What an attacker on the WAN can do*). The `inet` table queues
IPv6 only when the daemon's `AF_INET6` bind succeeds; otherwise the kernel drops (fail-closed)
(`docs/openwrt.md`, *Enforcement scope and gaps*).

## Enforcement scope and gaps

- [docs/openwrt.md → Enforcement scope and gaps](openwrt.md#enforcement-scope-and-gaps) — the per-family queue table (`queue_num` 100 for IPv4, `queue_num+1` for IPv6), the fail-closed bind note, and the stateful-IPv6 canonical-pattern note.
- [SECURITY.md → Threat model (router deployment)](../SECURITY.md#threat-model-router-deployment) — the *Enforced* list (LAN→WAN IPv4/IPv6 queued) and the WAN attacker's IPv6 evasion attempt.
- [SECURITY.md → Residual gaps](../SECURITY.md#residual-gaps) — "Stateful IPv6": kernels whose `nfnetlink_queue` does not deliver conntrack attributes for IPv6 make IPv6 packets arrive as INVALID and they are dropped; stateless IPv6 rules still work.
- [docs/openwrt.md → Recovery (LAN→WAN blocked)](openwrt.md#recovery-lanwan-blocked) — what to do when forwarding (either family) is blocked.

## Policy semantics

- [docs/design/architecture.md → 5.3 Address semantics](design/architecture.md#53-address-semantics) and [→ 5.5 Connection state vs packet direction](design/architecture.md#55-connection-state-vs-packet-direction) — how addresses and state are matched.
- [docs/design/architecture.md → 4. Policy schema (YAML)](design/architecture.md#4-policy-schema-yaml) — where CIDRs and rules are declared.

## Implementation

- [`internal/hook/hook.go`](../internal/hook/hook.go) — the ruleset and the queue rules.
- [`internal/policy/prefix.go`](../internal/policy/prefix.go) — CIDR matching.
- [`internal/policy/engine.go`](../internal/policy/engine.go) — the accepted-connection key.
- [`internal/policy/tuplekey_family_test.go`](../internal/policy/tuplekey_family_test.go) — the address-family tag test.

## Note on older text

`docs/design/architecture.md` §2.1 (*nftables ruleset (canonical form)*) and §6.3 (*Unsupported
protocols*) described the earlier IPv4-only `ip` table ("IPv6 traffic never reaches the queue")
until 2026-12-10; both sections now describe the `inet` hook and the per-family queues above.
Release notes and evidence documents written before the change (`docs/release-notes-v0.1.0.md`,
`docs/release/*`) keep the wording of the release they record.
