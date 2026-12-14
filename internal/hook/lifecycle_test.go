package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const guardListing = `table inet goshisen { # handle 77
 chain forward { # handle 3
  comment "goshisen:boot-v1"
  type filter hook forward priority filter; policy drop;
 }
}
`

func TestLifecycleOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, listing string
		state         HookState
		handle        uint64
	}{
		{"guard", guardListing, HookModified, 77},
		{"old guard", dropLine(guardListing, "comment"), HookConflict, 0},
		{"wrong policy", strings.Replace(guardListing, "drop", "accept", 1), HookConflict, 0},
		{"guard with rules", insertAfter(guardListing, "policy drop", ` counter comment "goshisen:ct-v1" # handle 4`), HookConflict, 0},
		{"guard with other object", beforeTableEnd(guardListing, " set other {\n type ipv4_addr\n }\n"), HookConflict, 0},
		{"unmarked legacy", strings.ReplaceAll(healthyOpenWrt, "goshisen:", "legacy:"), HookConflict, 0},
		{"other chain", strings.Replace(healthyOpenWrt, "chain forward", "chain guest", 1), HookConflict, 0},
		{"empty", "table inet goshisen { # handle 42\n}\n", HookConflict, 0},
		{"wrong family", strings.Replace(healthyOpenWrt, "queue-v4", "queue-v6", 1), HookConflict, 0},
		{"wrong chain role", strings.Replace(healthyOpenWrt, "marker-v1", "ct-v1", 1), HookConflict, 0},
		{"future version", strings.Replace(healthyOpenWrt, "marker-v1", "marker-v2", 1), HookConflict, 0},
		{"noncanonical version", strings.Replace(healthyOpenWrt, "marker-v1", "marker-v01", 1), HookConflict, 0},
		{"truncated", guardListing + "table ip other {\n", HookUnverifiable, 0},
		{"duplicate", guardListing + guardListing, HookUnverifiable, 0},
		{"missing handle", strings.Replace(guardListing, " # handle 77", "", 1), HookUnverifiable, 0},
		{"zero handle", strings.Replace(guardListing, "77", "0", 1), HookUnverifiable, 0},
		{"unreadable", "unexpected output", HookUnverifiable, 0},
		{"intact", healthyOpenWrt, HookIntact, 1},
		{"owned drift", dropLine(healthyOpenWrt, "queue-v6"), HookModified, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, detail, h := InspectHook(tc.listing, wantOpenWrt())
			if state != tc.state || h != tc.handle {
				t.Fatalf("state=%s handle=%d: %s", state, h, detail)
			}
			dir := fakeNftWithDisable(t, tc.listing)
			withPath(t, dir)
			if tc.handle == 0 {
				if err := Guard(); err == nil {
					t.Error("guard accepted unknown table")
				}
				if err := Cleanup(); err == nil || !strings.Contains(err.Error(), "refusing to write") {
					t.Errorf("cleanup did not refuse: %v", err)
				}
			} else if err := Guard(); err != nil {
				t.Errorf("repeated guard: %v", err)
			}
		})
	}
}

func TestCleanupReportsDeleteFailure(t *testing.T) {
	dir := t.TempDir()
	withPath(t, dir)
	t.Setenv("NFT_LOG", filepath.Join(dir, "writes"))
	script := `#!/bin/sh
case "$*" in
 '-a list ruleset') [ "$listing" != error ] || exit 1; printf '%s' "$listing";;
 *) cat >> "$NFT_LOG"; echo 'Operation not permitted' >&2; exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("listing", "")
	if err := Cleanup(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("listing", "error")
	if err := Cleanup(); err == nil {
		t.Fatal("listing error treated as absence")
	}
	t.Setenv("listing", guardListing)
	lock, err := LockWriter()
	if err != nil {
		t.Fatal(err)
	}
	err = Cleanup()
	lock.Close()
	if err == nil || !strings.Contains(err.Error(), "writer lock") {
		t.Fatalf("cleanup during daemon: %v", err)
	}
	if err := Cleanup(); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("cleanup lost failure: %v", err)
	}
	log, err := os.ReadFile(os.Getenv("NFT_LOG"))
	if err != nil || string(log) != "delete table inet handle 77\n" {
		t.Fatalf("batches %q, %v", log, err)
	}
}

func TestDisableOffloadRespectsHookOwnership(t *testing.T) {
	for _, line := range []string{"flowtable ft {\n }", "chain forward {\n flow add @ft # handle 5\n }"} {
		text := "table inet goshisen { # handle 42\n " + line + "\n}\n"
		withPath(t, fakeNftWithDisable(t, text))
		if r := DisableFlowOffload(); r.State != FlowOffloadFailed || !r.Active {
			t.Fatalf("offload state: %+v", r)
		}
		if got, err := ListRuleset(); err != nil || got != text {
			t.Fatalf("offload mutation: %q %v", got, err)
		}
	}
}
