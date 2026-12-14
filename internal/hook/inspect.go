// Hook-presence inspection (Phase 4, F1).
//
// The daemon owns exactly one nftables table (Table) and writes it as one
// atomic transaction. Nothing re-reads it while the process runs, so a table
// that disappears or is edited stays invisible: /readyz keeps answering and
// packets keep being forwarded without a verdict. This file makes "is the
// application's hook still there, and is it still ours?" answerable from the
// ruleset text the daemon already reads every tick — pure, read-only and with
// no new subprocess.
//
// Ownership is proven by marker comments (see Build): every chain and every
// rule the application writes carries `comment "goshisen:<role>-v<schema>"`. A
// table whose content is not provably ours is never written to — an operator
// or a third-party tool putting objects into the application table is a
// decision the daemon must not silently undo.
//
// The checks are semantic, never textual: the kernel reorders set elements
// (`ct state { new, ... }` comes back as `{ invalid, established, ... }`),
// prints its own normalizations (`priority 1` reads back as
// `priority filter + 1`, `dnat to` as `dnat ip to`) and adds
// `counter packets 0 bytes 0`, so a byte-diff against Build() would report
// drift on a healthy table.
package hook

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// markerPrefix is the namespace of every marker comment the application
// writes. A marker is `goshisen:<role>-v<schema>`: the role names the object's
// function, the trailing number is the marker schema.
const markerPrefix = "goshisen:"

// markerSchema is the marker schema this binary writes and understands. A
// table carrying another version belongs to another binary: it is reported as
// an ownership conflict and never rewritten.
const markerSchema = 1

// Chain and rule roles, one per object kind Build emits.
const (
	roleChain  = "marker"   // a chain's own comment
	roleCT     = "ct"       // the conntrack-activation rule
	roleQueue4 = "queue-v4" // the IPv4 NFQUEUE rule
	roleQueue6 = "queue-v6" // the IPv6 NFQUEUE rule
	roleDnat   = "dnat"     // one DNAT rule
	roleMasq   = "masq"     // the MASQUERADE rule
)

// knownRole reports whether role is a role this binary writes. A marker with
// an unknown role is treated as someone else's: the daemon refuses to write.
func knownRole(role string) bool {
	switch role {
	case roleChain, roleCT, roleQueue4, roleQueue6, roleDnat, roleMasq:
		return true
	}
	return false
}

// markerComment renders the marker comment statement for role.
func markerComment(role string) string {
	return fmt.Sprintf("comment %q", markerPrefix+role+"-v"+strconv.Itoa(markerSchema))
}

// HookState is the outcome of inspecting the application-owned table.
type HookState int

const (
	// HookIntact: the table exists, everything in it is provably
	// application-owned, and its content matches the desired ruleset.
	HookIntact HookState = iota
	// HookAbsent: no `table inet goshisen` in this namespace. Nothing can
	// be clobbered, so reconciliation is allowed.
	HookAbsent
	// HookModified: the table exists and is fully application-owned, but
	// required content differs (a chain's placement, the conntrack rule, a
	// queue rule, the NAT chains). Reconciliation is allowed: the content
	// is provably ours.
	HookModified
	// HookConflict: the table exists but holds at least one object with no
	// marker, or with a marker schema/role this binary does not know.
	// Something else owns this name: never write, report instead.
	HookConflict
	// HookUnverifiable: the observation itself failed, or its output could
	// not be parsed. Never act on an unknown state.
	HookUnverifiable
)

func (s HookState) String() string {
	switch s {
	case HookIntact:
		return "intact"
	case HookAbsent:
		return "absent"
	case HookModified:
		return "modified"
	case HookConflict:
		return "ownership-conflict"
	default:
		return "unverifiable"
	}
}

// Reconcilable reports whether the state permits the daemon to write its
// ruleset: absent (nothing to clobber) or modified (all content proven ours).
// A conflict and an unverifiable state never may.
func (s HookState) Reconcilable() bool { return s == HookAbsent || s == HookModified }

// parsedRule is one rule line inside the application table.
type parsedRule struct {
	line      string
	marker    string // raw marker comment, "" when the rule carries none
	role      string
	version   int
	hasMarker bool
}

// parsedChain is one chain inside the application table.
type parsedChain struct {
	name      string
	marker    string // raw marker comment, "" when the chain carries none
	role      string
	version   int
	hasMarker bool
	typeLine  string
	rules     []parsedRule
	foreign   []string // unparsable content inside the chain
}

// parsedTable is the application table's parsed content.
type parsedTable struct {
	chains  []*parsedChain
	foreign []string // content in the table that is neither a chain nor a rule
}

func (t *parsedTable) chain(name string) *parsedChain {
	for _, c := range t.chains {
		if c.name == name {
			return c
		}
	}
	return nil
}

// roles counts every marked rule by role across the whole table.
func (t *parsedTable) roles() map[string]int {
	out := map[string]int{}
	for _, c := range t.chains {
		for _, r := range c.rules {
			if r.hasMarker {
				out[r.role]++
			}
		}
	}
	return out
}

var (
	// markerRE extracts a `comment "..."` attribute from a chain or rule line.
	markerRE = regexp.MustCompile(`comment "([^"]*)"`)
	// queueRE extracts the queue number of an NFQUEUE statement. nft >= 1.1
	// prints `queue to N`; older releases print `queue num N`.
	queueRE = regexp.MustCompile(`\bqueue (?:to|num) ([0-9]+)`)
)

func markerFromLine(line string) string {
	m := markerRE.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return m[1]
}

// splitMarker parses `goshisen:<role>-v<schema>`. ok is false for anything
// that is not a marker of this namespace, or whose version is not a positive
// integer (a malformed marker is not a license to write).
func splitMarker(raw string) (role string, version int, ok bool) {
	if !strings.HasPrefix(raw, markerPrefix) {
		return "", 0, false
	}
	rest := raw[len(markerPrefix):]
	i := strings.LastIndex(rest, "-v")
	if i <= 0 || i+2 >= len(rest) {
		return "", 0, false
	}
	v, err := strconv.Atoi(rest[i+2:])
	if err != nil || v <= 0 {
		return "", 0, false
	}
	return rest[:i], v, true
}

func isTableHeader(line string) bool {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "table" || f[1] != "inet" {
		return false
	}
	return strings.Trim(f[2], "{") == Table
}

func isChainHeader(line string) bool {
	f := strings.Fields(line)
	return len(f) >= 3 && f[0] == "chain" && strings.HasSuffix(f[2], "{")
}

func chainName(line string) string {
	f := strings.Fields(line)
	return strings.Trim(f[1], "{")
}

// parseAppTable extracts the application table from `nft -a list ruleset`
// output. A nil table with a nil error means the table is not in the ruleset.
// An error means the output could not be trusted (truncated or unexpected),
// which the caller must report as HookUnverifiable.
func parseAppTable(text string) (*parsedTable, error) {
	var (
		tbl     *parsedTable
		cur     *parsedChain
		depth   int
		inTable bool
	)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			// Blank line, or one of nft's own `# Warning: ...` banners.
			continue
		}
		open, close := strings.Count(line, "{"), strings.Count(line, "}")
		switch {
		case !inTable:
			if isTableHeader(line) {
				inTable, tbl = true, &parsedTable{}
				depth = open - close
			}
		case depth == 1:
			// Directly inside the table: chains, or content the
			// application never writes.
			switch {
			case isChainHeader(line):
				cur = &parsedChain{name: chainName(line)}
				tbl.chains = append(tbl.chains, cur)
				depth += open - close
			case close == 1 && open == 0:
				inTable, depth = false, 0
			default:
				tbl.foreign = append(tbl.foreign, line)
				depth += open - close
			}
		default:
			// Inside a chain (cur != nil) or inside foreign content.
			switch {
			case close == 1 && open == 0:
				if cur != nil && depth == 2 {
					cur = nil
				}
				depth--
			case cur == nil:
				depth += open - close
			case strings.HasPrefix(line, "comment "):
				cur.marker = markerFromLine(line)
				cur.role, cur.version, cur.hasMarker = splitMarker(cur.marker)
			case strings.HasPrefix(line, "type "):
				cur.typeLine = line
			case strings.Contains(line, "# handle "):
				r := parsedRule{line: line, marker: markerFromLine(line)}
				r.role, r.version, r.hasMarker = splitMarker(r.marker)
				cur.rules = append(cur.rules, r)
			default:
				cur.foreign = append(cur.foreign, line)
			}
		}
	}
	if inTable || depth != 0 {
		return nil, fmt.Errorf("table inet %s is unterminated (truncated or unexpected nft output)", Table)
	}
	return tbl, nil
}

// conflicts lists every reason the table is not provably application-owned.
func (t *parsedTable) conflicts() []string {
	var out []string
	for _, line := range t.foreign {
		out = append(out, fmt.Sprintf("object %q in table inet %s carries no marker", line, Table))
	}
	for _, c := range t.chains {
		switch {
		case !c.hasMarker:
			out = append(out, fmt.Sprintf("chain %q carries no %s marker", c.name, markerPrefix))
		case !knownRole(c.role) || c.version != markerSchema:
			out = append(out, fmt.Sprintf("chain %q carries a marker this binary does not know (%q)", c.name, c.marker))
		}
		for _, r := range c.rules {
			switch {
			case !r.hasMarker:
				out = append(out, fmt.Sprintf("rule in chain %q carries no %s marker (%s)", c.name, markerPrefix, r.line))
			case !knownRole(r.role) || r.version != markerSchema:
				out = append(out, fmt.Sprintf("rule in chain %q carries a marker this binary does not know (%q)", c.name, r.marker))
			}
		}
		for _, line := range c.foreign {
			out = append(out, fmt.Sprintf("object %q in chain %q carries no marker", line, c.name))
		}
	}
	return out
}

// InspectHook classifies table inet goshisen from `nft -a list ruleset` output
// against the ruleset the daemon wants installed. Pure: it reads text, never
// the system.
func InspectHook(text string, want Ruleset) (HookState, string) {
	tbl, err := parseAppTable(text)
	if err != nil {
		return HookUnverifiable, err.Error()
	}
	if tbl == nil {
		return HookAbsent, fmt.Sprintf("table inet %s is not in the ruleset", Table)
	}
	if conflicts := tbl.conflicts(); len(conflicts) > 0 {
		return HookConflict, "not provably application-owned: " + strings.Join(conflicts, "; ")
	}
	if diffs := contentDiffs(tbl, want); len(diffs) > 0 {
		return HookModified, strings.Join(diffs, "; ")
	}
	return HookIntact, "hook present and application-owned"
}

// contentDiffs lists the ways the (provably application-owned) table differs
// from the ruleset the daemon wants installed.
func contentDiffs(t *parsedTable, want Ruleset) []string {
	var out []string
	roles := t.roles()

	fwd := t.chain("forward")
	if fwd == nil {
		out = append(out, `chain "forward" is missing`)
	} else if !chainPlacementOK(fwd.typeLine, want.Scope) {
		out = append(out, fmt.Sprintf(`chain "forward" placement changed (%q)`, fwd.typeLine))
	}

	out = append(out, countDiffs(roles, roleCT, 1, "the conntrack rule")...)
	if roles[roleCT] == 1 && !ruleContains(t, roleCT, "ct state") {
		out = append(out, "the conntrack rule no longer activates connection tracking")
	}
	out = append(out, queueDiffs(t, roles, roleQueue4, want.Filter.QueueNum, "IPv4")...)
	out = append(out, queueDiffs(t, roles, roleQueue6, want.Filter.QueueNum+1, "IPv6")...)

	// NAT: exactly the chains and rules Build emits for this configuration,
	// and nothing when NAT is disabled.
	wantChains := map[string]bool{"forward": true}
	wantDnat := 0
	if want.Nat.Enabled {
		wantDnat = len(want.Nat.Dnat)
		wantChains["dstnat"] = true
		out = append(out, countDiffs(roles, roleDnat, wantDnat, "DNAT rules")...)
		if want.Nat.Masquerade.Enabled {
			wantChains["srcnat"] = true
			out = append(out, countDiffs(roles, roleMasq, 1, "the MASQUERADE rule")...)
		}
	}
	for _, c := range t.chains {
		if !wantChains[c.name] {
			out = append(out, fmt.Sprintf("chain %q is not part of the desired ruleset", c.name))
		}
	}
	expected := map[string]bool{roleCT: true, roleQueue4: true, roleQueue6: true}
	if want.Nat.Enabled {
		if wantDnat > 0 {
			expected[roleDnat] = true
		}
		if want.Nat.Masquerade.Enabled {
			expected[roleMasq] = true
		}
	}
	for role, n := range roles {
		if !expected[role] && knownRole(role) {
			out = append(out, fmt.Sprintf("%d unexpected %q rule(s)", n, role))
		}
	}
	sort.Strings(out)
	return out
}

func countDiffs(roles map[string]int, role string, want int, what string) []string {
	switch n := roles[role]; {
	case n == want:
		return nil
	case n == 0:
		return []string{what + " is missing"}
	case n > want:
		return []string{fmt.Sprintf("%s is duplicated (%d present)", what, n)}
	default:
		return []string{fmt.Sprintf("%s: %d present, want %d", what, n, want)}
	}
}

func queueDiffs(t *parsedTable, roles map[string]int, role string, want int, family string) []string {
	if out := countDiffs(roles, role, 1, "the "+family+" NFQUEUE rule"); out != nil {
		return out
	}
	got, ok := queueNumber(t, role)
	switch {
	case !ok:
		return []string{fmt.Sprintf("the %s NFQUEUE rule has no queue number", family)}
	case got != want:
		return []string{fmt.Sprintf("the %s NFQUEUE rule queues to %d, want %d", family, got, want)}
	}
	return nil
}

func queueNumber(t *parsedTable, role string) (int, bool) {
	for _, c := range t.chains {
		for _, r := range c.rules {
			if !r.hasMarker || r.role != role {
				continue
			}
			if m := queueRE.FindStringSubmatch(r.line); m != nil {
				n, err := strconv.Atoi(m[1])
				if err == nil {
					return n, true
				}
			}
		}
	}
	return 0, false
}

func ruleContains(t *parsedTable, role, substr string) bool {
	for _, c := range t.chains {
		for _, r := range c.rules {
			if r.hasMarker && r.role == role && strings.Contains(r.line, substr) {
				return true
			}
		}
	}
	return false
}

// priorityNames are the nftables base hook priorities the application can
// place a chain at. The kernel prints a numeric offset against the base
// (`priority 1` reads back as `priority filter + 1`), so the expected
// placement is compared numerically, never as text.
var priorityNames = map[string]int{
	"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0, "security": 50, "srcnat": 100,
}

// chainPlacementOK reports whether the chain's `type` statement is the one the
// desired scope asks for: the forward hook, this binary's priority and policy.
func chainPlacementOK(typeLine string, scope Scope) bool {
	wantPriority, wantPolicy := 0, "drop"
	if scope == ScopeOpenWrt {
		wantPriority, wantPolicy = 1, "accept"
	}
	parts := strings.Split(typeLine, ";")
	f := strings.Fields(parts[0])
	if len(f) < 5 || f[0] != "type" || f[1] != "filter" || f[2] != "hook" || f[3] != "forward" || f[4] != "priority" {
		return false
	}
	prio, ok := parsePriority(strings.Join(f[5:], " "))
	if !ok || prio != wantPriority {
		return false
	}
	if len(parts) < 2 {
		return false
	}
	pf := strings.Fields(parts[1])
	return len(pf) == 2 && pf[0] == "policy" && pf[1] == wantPolicy
}

// parsePriority evaluates an nft priority expression: a base name or a number
// (`filter`, `0`, `-100`), optionally with one additive offset, printed either
// apart (`filter + 1`, `filter - 1`) or attached (`filter+1`).
func parsePriority(expr string) (int, bool) {
	f := strings.Fields(expr)
	switch len(f) {
	case 0:
		return 0, false
	case 1:
		tok := f[0]
		if n, err := strconv.Atoi(tok); err == nil {
			return n, true
		}
		if v, ok := priorityNames[tok]; ok {
			return v, true
		}
		// A base with an attached offset: `filter+1`, `filter-1`.
		for i := 1; i < len(tok); i++ {
			if tok[i] != '+' && tok[i] != '-' {
				continue
			}
			base, ok := priorityNames[tok[:i]]
			if !ok {
				return 0, false
			}
			off, err := strconv.Atoi(tok[i:])
			if err != nil {
				return 0, false
			}
			return base + off, true
		}
		return 0, false
	case 2: // `filter +1` / `filter -1`
		base, ok := priorityNames[f[0]]
		if !ok {
			return 0, false
		}
		off, err := strconv.Atoi(f[1])
		if err != nil {
			return 0, false
		}
		return base + off, true
	case 3: // `filter + 1` / `filter - 1`
		base, ok := priorityNames[f[0]]
		if !ok || (f[1] != "+" && f[1] != "-") {
			return 0, false
		}
		off, err := strconv.Atoi(f[2])
		if err != nil {
			return 0, false
		}
		if f[1] == "-" {
			off = -off
		}
		return base + off, true
	default:
		return 0, false
	}
}
