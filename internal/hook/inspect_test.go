package hook

import (
	"strings"
	"testing"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/config"
)

// healthyRuleset is the kernel's own rendering of the full application
// ruleset. Captured from a live kernel in a throwaway network namespace
// (`nft -a list ruleset`, nftables 1.1.7): the tab indentation, the `# handle`
// suffixes, the reordered conntrack set (`{ invalid, established, related,
// new, untracked }` where Build emits `{ new, established, related, invalid,
// untracked }`) and `dnat ip to` are all exactly what the kernel prints. The
// `queue to N` statements are the one part that could not be installed for
// real on the capturing host — its kernel has no nfnetlink_queue — so they
// carry the rendering shape a host that has it prints, and are covered by the
// privileged integration suite on a host that does.
const healthyRuleset = `# Warning: table ip nat is managed by iptables-nft, do not mix with legacy iptables rules
table ip nat { # handle 1
	chain DOCKER { # handle 1
		iifname != "docker0" tcp dport 3306 counter packets 0 bytes 0 accept # handle 2
	}
}
table inet goshisen { # handle 1
	chain forward { # handle 1
		comment "goshisen:marker-v1"
		type filter hook forward priority filter; policy drop;
		ct state { invalid, established, related, new, untracked } counter packets 0 bytes 0 comment "goshisen:ct-v1" # handle 5
		meta nfproto ipv4 meta l4proto { tcp, udp } counter packets 0 bytes 0 queue to 40 comment "goshisen:queue-v4-v1" # handle 7
		meta nfproto ipv6 meta l4proto { tcp, udp } counter packets 0 bytes 0 queue to 41 comment "goshisen:queue-v6-v1" # handle 9
	}

	chain dstnat { # handle 2
		comment "goshisen:marker-v1"
		type nat hook prerouting priority dstnat; policy accept;
		ip daddr 10.99.0.1 tcp dport 80 dnat ip to 10.99.1.2:8080 comment "goshisen:dnat-v1" # handle 10
		ip daddr 10.99.0.1 udp dport 53 dnat ip to 10.99.1.2:53 comment "goshisen:dnat-v1" # handle 11
	}

	chain srcnat { # handle 3
		comment "goshisen:marker-v1"
		type nat hook postrouting priority srcnat; policy accept;
		oifname "eth1" masquerade comment "goshisen:masq-v1" # handle 12
	}
}
`

// healthyOpenWrt is the same kernel rendering for the openwrt scope: the
// forward chain sits after firewall4 (`priority filter + 1`, policy accept,
// the base name plus the offset the kernel prints) and there are no NAT
// chains — firewall4 owns NAT there.
const healthyOpenWrt = `table inet goshisen { # handle 1
	chain forward { # handle 1
		comment "goshisen:marker-v1"
		type filter hook forward priority filter + 1; policy accept;
		ct state { established, invalid, related, new, untracked } counter packets 0 bytes 0 comment "goshisen:ct-v1" # handle 5
		meta nfproto ipv4 meta l4proto { tcp, udp } counter packets 0 bytes 0 queue to 40 comment "goshisen:queue-v4-v1" # handle 7
		meta nfproto ipv6 meta l4proto { tcp, udp } counter packets 0 bytes 0 queue to 41 comment "goshisen:queue-v6-v1" # handle 9
	}
}
`

// wantOpenWrt is the ruleset healthyOpenWrt was rendered from.
func wantOpenWrt() Ruleset {
	return Ruleset{Filter: FilterConfig{QueueNum: 40}, Scope: ScopeOpenWrt}
}

// wantNAT is the ruleset healthyRuleset was rendered from.
func wantNAT() Ruleset {
	return Ruleset{
		Filter: FilterConfig{QueueNum: 40},
		Nat: config.NatConfig{
			Enabled:    true,
			Masquerade: config.MasqueradeConfig{Enabled: true, OutIface: "eth1"},
			Dnat: []config.DnatRule{
				{Name: "web", Protocol: "tcp", PublicIP: "10.99.0.1", PublicPort: 80, TargetIP: "10.99.1.2", TargetPort: 8080},
				{Name: "dns", Protocol: "udp", PublicIP: "10.99.0.1", PublicPort: 53, TargetIP: "10.99.1.2", TargetPort: 53},
			},
		},
	}
}

// wantFilter is the filter-only ruleset (no NAT) with the queue numbers
// healthyRuleset uses.
func wantFilter() Ruleset { return Ruleset{Filter: FilterConfig{QueueNum: 40}} }

func TestInspectHookClassifies(t *testing.T) {
	nat := wantNAT()
	filter := wantFilter()

	cases := []struct {
		name   string
		text   string
		want   Ruleset
		state  HookState
		detail string // substring the detail must carry
	}{
		{
			name:  "healthy with NAT",
			text:  healthyRuleset,
			want:  nat,
			state: HookIntact,
		},
		{
			name: "healthy NAT ruleset under a filter-only config is drift",
			text: healthyRuleset,
			want: filter,
			// The NAT chains are marked as ours, so this is a repair
			// target, never a conflict.
			state:  HookModified,
			detail: "not part of the desired ruleset",
		},
		{
			name:  "openwrt placement reads back as filter + 1",
			text:  healthyOpenWrt,
			want:  wantOpenWrt(),
			state: HookIntact,
		},
		{
			name:  "openwrt placement reads back as a bare number",
			text:  strings.Replace(healthyOpenWrt, "priority filter + 1; policy accept;", "priority 1; policy accept;", 1),
			want:  wantOpenWrt(),
			state: HookIntact,
		},
		{
			name: "openwrt ruleset under a forward-all config is drift",
			text: healthyOpenWrt,
			want: filter,
			// Policy accept in a forward-all deployment: the marked
			// content is ours, so repair (not conflict) is correct.
			state:  HookModified,
			detail: "placement changed",
		},
		{
			name:   "absent: another firewall's ruleset only",
			text:   "# Warning: table ip nat is managed by iptables-nft, do not mix with legacy iptables rules\ntable ip nat {\n}\n",
			want:   filter,
			state:  HookAbsent,
			detail: "not in the ruleset",
		},
		{
			name:   "absent: empty read",
			text:   "",
			want:   filter,
			state:  HookAbsent,
			detail: "not in the ruleset",
		},
		{
			name:   "conflict: empty table",
			text:   "table inet goshisen { # handle 1\n}\n",
			want:   filter,
			state:  HookConflict,
			detail: "empty table",
		},
		{
			name:   "modified: IPv4 queue rule deleted",
			text:   dropLine(healthyRuleset, "queue-v4-v1"),
			want:   filter,
			state:  HookModified,
			detail: "the IPv4 NFQUEUE rule is missing",
		},
		{
			name:   "modified: both queue rules deleted",
			text:   dropLine(dropLine(healthyRuleset, "queue-v4-v1"), "queue-v6-v1"),
			want:   filter,
			state:  HookModified,
			detail: "the IPv4 NFQUEUE rule is missing",
		},
		{
			name:   "modified: IPv4 queue rule moved to the v6 queue",
			text:   strings.Replace(healthyRuleset, "queue to 40 comment", "queue to 41 comment", 1),
			want:   filter,
			state:  HookModified,
			detail: "queues to 41, want 40",
		},
		{
			name: "modified: IPv6 queue rule duplicated",
			text: strings.Replace(healthyRuleset,
				"\t}\n\n\tchain dstnat {",
				"\t\tmeta nfproto ipv6 meta l4proto { tcp, udp } counter packets 0 bytes 0 queue to 41 comment \"goshisen:queue-v6-v1\" # handle 12\n\t}\n\n\tchain dstnat {", 1),
			want:   filter,
			state:  HookModified,
			detail: "IPv6 NFQUEUE rule is duplicated",
		},
		{
			name:   "modified: conntrack rule deleted",
			text:   dropLine(healthyRuleset, "goshisen:ct-v1"),
			want:   filter,
			state:  HookModified,
			detail: "conntrack rule is missing",
		},
		{
			name:   "conflict: conntrack marker on counter only",
			text:   strings.Replace(healthyRuleset, "ct state { invalid, established, related, new, untracked } counter", "counter", 1),
			want:   filter,
			state:  HookConflict,
			detail: "inappropriate role",
		},
		{
			name:   "modified: a DNAT rule deleted",
			text:   dropLine(healthyRuleset, "udp dport 53"),
			want:   nat,
			state:  HookModified,
			detail: "DNAT rules: 1 present, want 2",
		},
		{
			name:   "modified: MASQUERADE rule deleted",
			text:   dropLine(healthyRuleset, "goshisen:masq-v1"),
			want:   nat,
			state:  HookModified,
			detail: "MASQUERADE rule is missing",
		},
		{
			name:   "conflict: an unmarked rule inside the application table",
			text:   insertAfter(healthyRuleset, `queue to 41 comment "goshisen:queue-v6-v1" # handle 9`, "\t\tmeta l4proto tcp counter accept # handle 99"),
			want:   filter,
			state:  HookConflict,
			detail: "carries no goshisen: marker",
		},
		{
			name:   "conflict: an unmarked chain inside the application table",
			text:   beforeTableEnd(healthyRuleset, "\tchain foreign { # handle 42\n\t\ttype filter hook forward priority 0; policy accept;\n\t\tcounter accept # handle 43\n\t}\n"),
			want:   filter,
			state:  HookConflict,
			detail: `chain "foreign" carries no goshisen: marker`,
		},
		{
			name:   "conflict: a set inside the application table",
			text:   beforeTableEnd(healthyRuleset, "\tset gsh_foreign {\n\t\ttype ipv4_addr\n\t}\n"),
			want:   filter,
			state:  HookConflict,
			detail: "carries no marker",
		},
		{
			name:   "conflict: a marker schema this binary does not know",
			text:   strings.Replace(healthyRuleset, `comment "goshisen:ct-v1"`, `comment "goshisen:ct-v2"`, 1),
			want:   filter,
			state:  HookConflict,
			detail: "marker this binary does not know",
		},
		{
			name:   "conflict: a marker role this binary does not know",
			text:   strings.Replace(healthyRuleset, `comment "goshisen:ct-v1"`, `comment "goshisen:telemetry-v1"`, 1),
			want:   filter,
			state:  HookConflict,
			detail: "marker this binary does not know",
		},
		{
			name:   "unverifiable: truncated ruleset",
			text:   strings.TrimSuffix(healthyRuleset, "}\n"),
			want:   filter,
			state:  HookUnverifiable,
			detail: "unterminated",
		},
		{
			name:   "conflict: a rule at table level, outside any chain",
			text:   beforeTableEnd(healthyRuleset, "\tmeta l4proto tcp counter accept # handle 98\n"),
			want:   filter,
			state:  HookConflict,
			detail: "carries no marker",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state, detail, handle := InspectHook(tc.text, tc.want)
			if (handle != 0) != (tc.state == HookModified || tc.state == HookIntact) {
				t.Errorf("unexpected handle %d for %s", handle, tc.state)
			}
			if state != tc.state {
				t.Fatalf("InspectHook = %s (%s), want %s", state, detail, tc.state)
			}
			if tc.detail != "" && !strings.Contains(detail, tc.detail) {
				t.Errorf("detail %q does not contain %q", detail, tc.detail)
			}
		})
	}
}

// TestHookStateReconcilable pins which states permit a write: only the two
// states whose content is provably the application's (absent: nothing to
// clobber; modified: everything in the table is marked).
func TestHookStateReconcilable(t *testing.T) {
	for _, tc := range []struct {
		state HookState
		want  bool
	}{
		{HookIntact, false},
		{HookAbsent, true},
		{HookModified, true},
		{HookConflict, false},
		{HookUnverifiable, false},
	} {
		if got := tc.state.Reconcilable(); got != tc.want {
			t.Errorf("%s.Reconcilable() = %v, want %v", tc.state, got, tc.want)
		}
	}
}

func TestHookStateString(t *testing.T) {
	for state, want := range map[HookState]string{
		HookIntact:       "intact",
		HookAbsent:       "absent",
		HookModified:     "modified",
		HookConflict:     "ownership-conflict",
		HookUnverifiable: "unverifiable",
		HookState(99):    "unverifiable",
	} {
		if got := state.String(); got != want {
			t.Errorf("HookState(%d).String() = %q, want %q", state, got, want)
		}
	}
}

// TestInspectHookIgnoresForeignTables proves the inspection never reads past
// the application table: every other table in the ruleset may be unmarked.
func TestInspectHookIgnoresForeignTables(t *testing.T) {
	text := healthyRuleset + "table inet fw4 { # handle 77\n\tchain forward { # handle 1\n\t\tcounter accept # handle 2\n\t}\n}\n"
	if state, detail, _ := InspectHook(text, wantNAT()); state != HookIntact {
		t.Fatalf("InspectHook = %s (%s), want intact: a foreign table must not make ours a conflict", state, detail)
	}
}

// dropLine removes the one line containing needle.
func dropLine(text, needle string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// insertAfter inserts extra after the first line containing needle.
func insertAfter(text, needle, extra string) string {
	var out []string
	done := false
	for _, line := range strings.Split(text, "\n") {
		out = append(out, line)
		if !done && strings.Contains(line, needle) {
			out = append(out, extra)
			done = true
		}
	}
	return strings.Join(out, "\n")
}

// beforeTableEnd inserts block as the last content of the application table,
// i.e. directly before its closing brace.
func beforeTableEnd(text, block string) string {
	return strings.TrimSuffix(text, "}\n") + block + "}\n"
}
