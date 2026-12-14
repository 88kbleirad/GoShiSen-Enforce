// Package hook provisions the application-owned nftables ruleset: a
// forward filter chain (default drop, queue TCP/UDP) plus optional NAT
// chains (dstnat: DNAT; srcnat: MASQUERADE). The entire ruleset is
// applied as one transaction via a single `nft -f` program, so a failed
// apply changes nothing (automatic rollback). Only the table `inet
// goshisen` is ever touched; no other table is listed, flushed, or
// modified.
package hook

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
)

// runNft runs nft with args and returns its combined output. It is a var so
// tests can exercise the failure paths without a kernel.
var runNft = func(args ...string) ([]byte, error) {
	return exec.Command("nft", args...).CombinedOutput() // #nosec G204 -- fixed binary "nft"; every call site passes a literal verb list plus the constant table name, never operator input
}

// Table is the nftables table name the application owns.
const Table = "goshisen"

// FilterConfig is what the filter chain needs to know.
type FilterConfig struct {
	// QueueNum is the NFQUEUE number.
	QueueNum int
}

// Scope selects the nftables hook placement.
type Scope string

const (
	// ScopeForwardAll queues all tcp/udp forwarded traffic (the default
	// lab/generic-Linux behavior).
	ScopeForwardAll Scope = "forward-all"
	// ScopeOpenWrt queues only traffic that firewall4 has already
	// accepted on the forward path, at priority 1 (after firewall4's
	// filter priority 0). The policy remains accept so packets that
	// are not queued (e.g. non-TCP/UDP, or traffic fw4 did not
	// forward) are not affected. This scope never creates NAT chains —
	// firewall4 owns NAT.
	ScopeOpenWrt Scope = "openwrt"
)

// Ruleset describes the full application ruleset.
type Ruleset struct {
	Filter FilterConfig
	Nat    config.NatConfig
	// Scope selects hook placement. Empty means ScopeForwardAll.
	Scope Scope
}

// Build renders the complete nftables program for the ruleset. The
// program is one transaction: if any line fails, the kernel applies
// none of it.
//
// Every chain and every rule carries a marker comment
// (`comment "goshisen:<role>-v<schema>"`): ownership of the table is a
// property of its contents, so the daemon can tell its own ruleset from a
// table someone else created or edited under the same name, and refuses to
// rewrite anything it cannot prove is its own (see inspect.go).
func Build(rs Ruleset) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", Table)
	switch rs.Scope {
	case ScopeOpenWrt:
		// OpenWrt: hook the forward path AFTER firewall4 (priority 1).
		// fw4's forward chain is at priority 0 with policy drop, so
		// only traffic fw4 accepted reaches us. Policy accept: packets
		// we don't queue (non-TCP/UDP, or non-forwarded) are never
		// affected. We never create NAT chains here — firewall4 owns
		// NAT.
		fmt.Fprintf(&b, "    chain forward {\n")
		fmt.Fprintf(&b, "        %s\n", markerComment(roleChain))
		fmt.Fprintf(&b, "        type filter hook forward priority 1; policy accept;\n")
		fmt.Fprintf(&b, "        ct state { new, established, related, invalid, untracked } counter %s\n", markerComment(roleCT))
		// `queue to N` is the nft >= 1.1 syntax; the legacy `queue num
		// N` fails to install the rule on nft 1.1+ ("Could not process
		// rule"), leaving the table without a queue rule (hook status
		// then reports "table goshisen exists but queue rule not
		// found"). Debian 12+/OpenWrt 25.12 ship nft 1.1.x.
		fmt.Fprintf(&b, "        meta nfproto ipv4 meta l4proto { tcp, udp } counter queue to %d %s\n", rs.Filter.QueueNum, markerComment(roleQueue4))
		// IPv6 is queued to QueueNum+1 so the daemon can bind a
		// dedicated AF_INET6 queue instance (nfnetlink_queue rejects a
		// second bind of the same queue number from one process). Both
		// rules are in the inet table; IPv4 flows go to QueueNum, IPv6
		// flows to QueueNum+1.
		fmt.Fprintf(&b, "        meta nfproto ipv6 meta l4proto { tcp, udp } counter queue to %d %s\n", rs.Filter.QueueNum+1, markerComment(roleQueue6))
		fmt.Fprintf(&b, "    }\n")
	default:
		fmt.Fprintf(&b, "    chain forward {\n")
		fmt.Fprintf(&b, "        %s\n", markerComment(roleChain))
		fmt.Fprintf(&b, "        type filter hook forward priority filter; policy drop;\n")
		// The conntrack expression activates the nf_conntrack hooks for
		// this table so forwarded packets get tracked; NFQUEUE only
		// attaches NFQA_CT/NFQA_CT_INFO for tracked packets
		// (nf_ct_get returns NULL otherwise), and the engine's state
		// matcher treats untracked packets as INVALID. This rule
		// matches every packet (untracked packets have state
		// `untracked`) and has no verdict, so it only forces tracking
		// and does not change which packets are queued.
		fmt.Fprintf(&b, "        ct state { new, established, related, invalid, untracked } counter %s\n", markerComment(roleCT))
		// `queue to N` is the nft >= 1.1 syntax; the legacy `queue num
		// N` fails to install the rule on nft 1.1+ ("Could not process
		// rule"), leaving the table without a queue rule (hook status
		// then reports "table goshisen exists but queue rule not
		// found"). Debian 12+/OpenWrt 25.12 ship nft 1.1.x.
		fmt.Fprintf(&b, "        meta nfproto ipv4 meta l4proto { tcp, udp } counter queue to %d %s\n", rs.Filter.QueueNum, markerComment(roleQueue4))
		fmt.Fprintf(&b, "        meta nfproto ipv6 meta l4proto { tcp, udp } counter queue to %d %s\n", rs.Filter.QueueNum+1, markerComment(roleQueue6))
		fmt.Fprintf(&b, "    }\n")
	}

	if rs.Nat.Enabled {
		fmt.Fprintf(&b, "    chain dstnat {\n")
		fmt.Fprintf(&b, "        %s\n", markerComment(roleChain))
		fmt.Fprintf(&b, "        type nat hook prerouting priority dstnat;\n")
		for _, d := range rs.Nat.Dnat {
			fmt.Fprintf(&b, "        meta l4proto %s ip daddr %s %s dport %d dnat to %s:%d %s\n",
				d.Protocol, d.PublicIP, d.Protocol, d.PublicPort,
				d.TargetIP, d.TargetPort, markerComment(roleDnat))
		}
		fmt.Fprintf(&b, "    }\n")
		if rs.Nat.Masquerade.Enabled {
			fmt.Fprintf(&b, "    chain srcnat {\n")
			fmt.Fprintf(&b, "        %s\n", markerComment(roleChain))
			fmt.Fprintf(&b, "        type nat hook postrouting priority srcnat;\n")
			fmt.Fprintf(&b, "        oifname %q masquerade %s\n", rs.Nat.Masquerade.OutIface, markerComment(roleMasq))
			fmt.Fprintf(&b, "    }\n")
		}
	}
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

// Install replaces the application-owned ruleset atomically in the
// current network namespace. The program is a single transaction:
// re-create the table (idempotent; absent is normal) and define the
// whole ruleset. If any line fails, the kernel applies none of it —
// the previous ruleset (or its absence) is preserved untouched. Only
// the table `inet goshisen` is ever touched. It is the startup path
// and keeps no timeout: the process is not ready until it returns.
func Install(rs Ruleset) error {
	return InstallContext(context.Background(), rs)
}

// InstallContext is Install with a caller-supplied deadline, used by the
// runtime reconciler: a wedged `nft` must not outlive the daemon or block
// shutdown. A command killed by the context applies nothing (the program is
// one transaction).
func InstallContext(ctx context.Context, rs Ruleset) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("hook: nft binary not found in PATH: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", Table)
	fmt.Fprintf(&b, "delete table inet %s\n", Table)
	b.WriteString(Build(rs))
	cmd := exec.CommandContext(ctx, "nft", "-f", "/dev/stdin")
	cmd.Stdin = strings.NewReader(b.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("hook: nft install aborted: %w (no changes applied)", ctxErr)
		}
		return fmt.Errorf("hook: nft install failed (no changes applied): %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Verify checks that the table and queue rule are present, returning an
// error otherwise. Read-only.
func Verify() error {
	out, err := exec.Command("nft", "list", "table", "inet", Table).CombinedOutput()
	if err != nil {
		return fmt.Errorf("hook: nft list failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// nft >= 1.1 prints "queue to N"; older prints "queue num N".
	if !strings.Contains(string(out), "queue num") && !strings.Contains(string(out), "queue to") {
		return fmt.Errorf("hook: table %s exists but queue rule not found", Table)
	}
	return nil
}

// Cleanup removes the application-owned table entirely (best-effort).
// This is the only cleanup path; it never touches other tables.
func Cleanup() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("hook: nft binary not found in PATH: %w", err)
	}
	// A missing table means there is nothing to remove, so cleanup stays
	// idempotent. Check first: `nft delete` on an absent table exits
	// non-zero, which must not be reported as a real failure (the operator
	// uses this to confirm the hook is gone). Any other listing error is
	// surfaced.
	if _, err := runNft("list", "table", "inet", Table); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil
		}
		return fmt.Errorf("hook: cleanup: %w", err)
	}
	if out, err := runNft("delete", "table", "inet", Table); err != nil {
		return fmt.Errorf("hook: delete table inet %s: %w: %s", Table, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ValidateNAT performs IPv4 checks on NAT config (used by config package
// tests and daemon startup).
func ValidateNAT(n config.NatConfig) error {
	if !n.Enabled {
		return nil
	}
	if n.Masquerade.Enabled && n.Masquerade.OutIface == "" {
		return fmt.Errorf("masquerade.out_iface is required")
	}
	seen := map[string]bool{}
	for _, d := range n.Dnat {
		if d.Name == "" {
			return fmt.Errorf("dnat rule name is required")
		}
		if seen[d.Name] {
			return fmt.Errorf("duplicate dnat name %q", d.Name)
		}
		seen[d.Name] = true
		if d.Protocol != "tcp" && d.Protocol != "udp" {
			return fmt.Errorf("dnat %s: protocol must be tcp or udp", d.Name)
		}
		pub, err := netip.ParseAddr(d.PublicIP)
		if err != nil || !pub.Is4() {
			return fmt.Errorf("dnat %s: public IP %q is not IPv4", d.Name, d.PublicIP)
		}
		tgt, err := netip.ParseAddr(d.TargetIP)
		if err != nil || !tgt.Is4() {
			return fmt.Errorf("dnat %s: target IP %q is not IPv4", d.Name, d.TargetIP)
		}
		if d.PublicPort < 1 || d.PublicPort > 65535 || d.TargetPort < 1 || d.TargetPort > 65535 {
			return fmt.Errorf("dnat %s: ports out of range", d.Name)
		}
	}
	return nil
}
