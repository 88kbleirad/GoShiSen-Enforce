// Hook-presence inspection (Phase 4, F1).
//
// The daemon uses the same read-only inspection for startup, reconciliation,
// guard handoff and cleanup. Markers identify an administratively reserved
// table. A privileged writer can copy them or edit an instance in place.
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
	// HookAbsent permits exclusive creation only.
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
	handle  uint64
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
	markerRE = regexp.MustCompile(`(?:^|\s)comment "([^"]*)"(?:;)?(?: # handle [0-9]+)?$`)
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
	if err != nil || v <= 0 || strconv.Itoa(v) != rest[i+2:] {
		return "", 0, false
	}
	return rest[:i], v, true
}

// Ignore braces in strings and handle annotations. A malformed dump must
// never grant permission to replace an existing table.
func braceDelta(line string) (int, error) {
	delta := 0
	quoted := false
	for i := 0; i < len(line); i++ {
		if quoted && line[i] == '\\' {
			i++
			continue
		}
		if line[i] == '"' {
			quoted = !quoted
		} else if !quoted {
			switch line[i] {
			case '#':
				return delta, nil
			case '{':
				delta++
			case '}':
				delta--
			}
		}
	}
	if quoted {
		return 0, fmt.Errorf("unterminated string in nft listing")
	}
	return delta, nil
}

func parseAppTable(text string) (*parsedTable, error) {
	var tbl *parsedTable
	var cur *parsedChain
	depth := 0
	inTarget := false
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "# Warning:") {
			continue
		}
		delta, err := braceDelta(line)
		if err != nil {
			return nil, err
		}
		if depth == 0 {
			f := strings.Fields(line)
			if len(f) < 4 || f[0] != "table" || f[3] != "{" || delta != 1 {
				return nil, fmt.Errorf("unexpected nft table header")
			}
			depth = 1
			inTarget = f[1] == "inet" && f[2] == Table
			if inTarget {
				if tbl != nil || len(f) != 7 || f[4] != "#" || f[5] != "handle" {
					return nil, fmt.Errorf("missing or ambiguous inet goshisen table handle")
				}
				h, err := strconv.ParseUint(f[6], 10, 64)
				if err != nil || h == 0 {
					return nil, fmt.Errorf("invalid inet goshisen table handle")
				}
				tbl = &parsedTable{handle: h}
			}
			continue
		}
		if depth+delta < 0 || strings.HasPrefix(line, "table ") {
			return nil, fmt.Errorf("ambiguous nft ruleset structure")
		}
		if inTarget {
			switch {
			case line == "}":
				if depth == 2 {
					cur = nil
				}
			case depth == 1 && strings.HasPrefix(line, "chain ") && delta == 1:
				f := strings.Fields(line)
				if len(f) != 6 || f[2] != "{" || f[3] != "#" || f[4] != "handle" || tbl.chain(f[1]) != nil {
					return nil, fmt.Errorf("ambiguous chain header in inet goshisen")
				}
				cur = &parsedChain{name: f[1]}
				tbl.chains = append(tbl.chains, cur)
			case depth != 2 || cur == nil || delta != 0:
				tbl.foreign = append(tbl.foreign, line)
			case strings.HasPrefix(line, "comment ") && cur.marker == "":
				cur.marker = markerFromLine(line)
				cur.role, cur.version, cur.hasMarker = splitMarker(cur.marker)
				if !cur.hasMarker {
					cur.foreign = append(cur.foreign, line)
				}
			case strings.HasPrefix(line, "type ") && cur.typeLine == "":
				cur.typeLine = line
			case strings.Contains(line, "# handle "):
				r := parsedRule{line: line, marker: markerFromLine(line)}
				r.role, r.version, r.hasMarker = splitMarker(r.marker)
				cur.rules = append(cur.rules, r)
			default:
				cur.foreign = append(cur.foreign, line)
			}
		}
		depth += delta
	}
	if depth != 0 {
		return nil, fmt.Errorf("unterminated nft table (truncated or unexpected output)")
	}
	return tbl, nil
}

func (t *parsedTable) bootGuard() bool {
	if len(t.chains) != 1 || len(t.foreign) != 0 {
		return false
	}
	c := t.chains[0]
	return c.name == "forward" && c.marker == "goshisen:boot-v1" && len(c.rules) == 0 && len(c.foreign) == 0 &&
		(c.typeLine == "type filter hook forward priority filter; policy drop;" || c.typeLine == "type filter hook forward priority 0; policy drop;")
}

func (t *parsedTable) conflict() string {
	if len(t.foreign) > 0 {
		return "unexpected object in inet goshisen carries no marker"
	}
	if len(t.chains) == 0 {
		return "empty table has no ownership markers"
	}
	for _, c := range t.chains {
		if !c.hasMarker {
			return fmt.Sprintf("chain %.64q carries no goshisen: marker", c.name)
		}
		if c.role != roleChain || c.version != markerSchema || (c.name != "forward" && c.name != "dstnat" && c.name != "srcnat") {
			return "chain has an unsupported name or marker"
		}
		if len(c.foreign) > 0 {
			return "unexpected object in chain carries no marker"
		}
		for _, r := range c.rules {
			if !r.hasMarker {
				return "rule carries no goshisen: marker"
			}
			if r.version != markerSchema || !knownRole(r.role) {
				return "rule carries a marker this binary does not know"
			}
			valid := false
			switch r.role {
			case roleCT:
				valid = c.name == "forward" && strings.HasPrefix(r.line, "ct state ")
			case roleQueue4, roleQueue6:
				family := "ipv4"
				if r.role == roleQueue6 {
					family = "ipv6"
				}
				valid = c.name == "forward" && strings.HasPrefix(r.line, "meta nfproto "+family+" ") && queueRE.MatchString(r.line)
			case roleDnat:
				valid = c.name == "dstnat" && strings.Contains(r.line, " dnat ")
			case roleMasq:
				valid = c.name == "srcnat" && strings.Contains(r.line, " masquerade ")
			}
			if !valid {
				return "rule marker in inappropriate role or chain"
			}
		}
	}
	return ""
}

// InspectHook returns a handle only for a positively identified table.
func InspectHook(text string, want Ruleset) (HookState, string, uint64) {
	tbl, err := parseAppTable(text)
	if err != nil {
		return HookUnverifiable, err.Error(), 0
	}
	if tbl == nil {
		return HookAbsent, "table inet goshisen is not in the ruleset", 0
	}
	if tbl.bootGuard() {
		return HookModified, "marked boot guard", tbl.handle
	}
	if conflict := tbl.conflict(); conflict != "" {
		return HookConflict, conflict, 0
	}
	if diffs := contentDiffs(tbl, want); len(diffs) > 0 {
		return HookModified, strings.Join(diffs, "; "), tbl.handle
	}
	return HookIntact, "hook present and application-owned", tbl.handle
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
