package integration

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Only the tested CLI inherits this PATH. The fixture writer and kernel
// snapshots are independent. Bash's timed read runs in the shim process so
// context cancellation can kill the paused command without orphaning a child.
type nftGate struct {
	path, dir string
	pipe      *os.File
}

func newNftGate(t *testing.T) *nftGate {
	t.Helper()
	dir := t.TempDir()
	fifo := filepath.Join(dir, "release")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	pipe, err := os.OpenFile(fifo, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pipe.Close() })
	script := `#!/bin/bash
set -eu
cd '` + dir + `'
nft='` + driftRealNft(t) + `'
pause_at() {
    if [[ -f $1 ]]; then
        mv "$1" paused
        read -r -t 8 <release
        rm paused
    fi
}
if [[ "$*" == '-a list ruleset' ]]; then
    "$nft" "$@" > listing
    echo read >> trace
    pause_at observed
    if [[ -f fault ]]; then
        case $(<fault) in
            error) echo 'forced read error' >&2; exit 1 ;;
            timeout) exec sleep 30 ;;
            truncated) sed '$d' listing; exit ;;
            malformed) echo 'invalid ruleset'; exit ;;
            nohandle) sed '/^table inet goshisen /s/# handle .*//' listing; exit ;;
            verification) if [[ -f installed ]]; then exit 1; fi ;;
        esac
    fi
    cat listing
elif [[ "$*" == 'list flowtables' ]]; then
    exec "$nft" "$@"
elif [[ "$*" == '-f /dev/stdin' ]]; then
    cat > batch
    pause_at submit
    echo write >> trace
    if [[ -f rollback ]]; then echo 'create table inet fw4' >> batch; fi
    if "$nft" "$@" <batch; then
        touch installed
        pause_at committed
    else
        echo rejected >> trace
        exit 1
    fi
else
    echo "other $*" >> trace
    exec "$nft" "$@"
fi
`
	g := &nftGate{dir: dir, pipe: pipe, path: driftWriteShim(t, script)}
	g.arm(t, "trace")
	return g
}

func (g *nftGate) arm(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(g.dir, name), nil, 0600); err != nil {
		t.Fatal(err)
	}
}

func (g *nftGate) await(t *testing.T) {
	t.Helper()
	driftWaitFor(t, "nft paused at barrier", 25*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(g.dir, "paused"))
		return err == nil
	})
}

func (g *nftGate) release(t *testing.T) {
	t.Helper()
	if _, err := g.pipe.WriteString("go\n"); err != nil {
		t.Fatal(err)
	}
}

func (g *nftGate) fault(t *testing.T, mode string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(g.dir, "fault"), []byte(mode), 0600); err != nil {
		t.Fatal(err)
	}
}

func (g *nftGate) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(g.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (g *nftGate) assertWrites(t *testing.T, n int) {
	t.Helper()
	trace := g.read(t, "trace")
	if strings.Count(trace, "write\n") != n || strings.Contains(trace, "other ") {
		t.Fatalf("want %d submitted batches and no unexpected operations, got:\n%s", n, trace)
	}
}

func (d *driftDaemon) awaitExit(t *testing.T, success bool, timeout time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- d.cmd.Wait() }()
	select {
	case err := <-done:
		d.cmd.Process = nil
		if (err == nil) != success || !d.cmd.ProcessState.Exited() {
			t.Fatalf("want success=%v, got %v\n%s", success, err, d.log())
		}
	case <-time.After(timeout):
		_ = d.cmd.Process.Kill()
		<-done
		d.cmd.Process = nil
		t.Fatalf("process still running after %s:\n%s", timeout, d.log())
	}
}

func ownershipCLI(t *testing.T, path string, success bool, args ...string) string {
	t.Helper()
	d := launchDriftProcess(t, path, args...)
	d.awaitExit(t, success, 12*time.Second)
	return d.log()
}

// At the first observation there is still time to withhold submission. Once
// nft receives the batch only the kernel's exclusive create or strict delete
// can protect the competing writer.
func TestHookStartupAndCleanupRaces(t *testing.T) {
	args := ownershipLab(t)
	neighbors := ownershipNeighbors(t)
	for _, tc := range []struct {
		name, stage string
		owned       bool
		command     []string
	}{
		{"startup-precheck", "observed", true, args},
		{"cleanup-precheck", "observed", true, []string{"hook", "cleanup"}},
		{"startup-creator", "submit", false, args},
		{"boot-creator", "submit", false, []string{"hook", "guard"}},
		{"startup-swap", "submit", true, args},
		{"cleanup-swap", "submit", true, []string{"hook", "cleanup"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newNftGate(t)
			program := foreignTarget
			if tc.owned {
				ownershipCLI(t, "", true, "hook", "guard")
				program = removeTarget + program
			}
			g.arm(t, tc.stage)
			p := launchDriftProcess(t, g.path, tc.command...)
			g.await(t)
			driftApply(t, program)
			winner := ownershipSnapshot(t)
			g.release(t)
			p.awaitExit(t, false, 8*time.Second)
			if driftQueueRows(t) != 0 || strings.Contains(p.log(), "NFQUEUE bound") {
				t.Fatal(p.log())
			}
			winner.assertUnchanged(t)
			if tc.stage == "observed" {
				g.assertWrites(t, 0)
			} else {
				g.assertRejected(t, 1)
			}
			neighbors.assertNeighbors(t)
			driftApply(t, removeTarget)
		})
	}
}

func TestHookReconcileRaces(t *testing.T) {
	args := ownershipLab(t)
	for _, tc := range []struct{ name, stage string }{
		{"recheck", "observed"}, {"creator", "submit"}, {"swap", "submit"},
		{"post-write", "committed"}, {"same-handle", "submit"}, {"fw4", "submit"},
		{"rollback", "submit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newNftGate(t)
			d := startDriftDaemonEnv(t, g.path, args...)
			ownershipReady(t, true)
			old := ownershipHandle(t)
			g.arm(t, tc.stage)
			if tc.name == "creator" {
				driftApply(t, removeTarget)
			} else {
				driftRemoveQueueRules(t)
			}
			g.await(t)
			switch tc.name {
			case "creator":
				driftApply(t, foreignTarget)
			case "fw4":
				driftApply(t, "delete table inet fw4\n"+strings.Replace(driftReloadProgram(1), "inet drift_fw4", "inet fw4", 1))
			case "same-handle":
				driftApply(t, "add chain inet goshisen uncoordinated\n")
				if ownershipHandle(t) != old {
					t.Fatal("edit replaced the table")
				}
			case "rollback":
				g.arm(t, "rollback")
			default:
				driftApply(t, removeTarget+foreignTarget)
			}
			winner := ownershipSnapshot(t)
			neighbors := ownershipNeighbors(t)
			g.release(t)
			assertRaceOutcome(t, g, tc.name, old, winner)
			neighbors.assertNeighbors(t)
			d.stop(t)
			driftApply(t, removeTarget)
		})
	}
}
func assertRaceOutcome(t *testing.T, g *nftGate, name, old string, winner nftSnapshot) {
	t.Helper()
	switch name {
	case "same-handle", "fw4":
		driftWaitFor(t, "verified repair", 10*time.Second, func() bool { return driftReconcileTotal(t, "success") == 1 })
		ownershipReady(t, true)
		assertReplaced(t, old)
		if name == "same-handle" {
			// Characterize the approved CLI limit in a disposable namespace. Handle
			// equality cannot protect edits between the last read and strict delete.
			if !strings.Contains(string(winner), "uncoordinated") || strings.Contains(string(ownershipSnapshot(t)), "uncoordinated") {
				t.Fatal("expected same-handle addition lost on replacement")
			}
			t.Log("same-handle edit lost under exclusive-writer contract")
		}
		ownershipTraffic(t)
		g.assertWrites(t, 2)
		return
	case "recheck":
		ownershipReady(t, false)
		// Allow the next observation to reclassify the conflict.
		waitForReads(t, g, 1)
		g.assertWrites(t, 1)
		assertNoRepair(t)
	default:
		driftWaitFor(t, "one failed repair", 8*time.Second, func() bool { return driftReconcileTotal(t, "failed") == 1 })
		ownershipReady(t, false)
		if name == "post-write" {
			g.assertWrites(t, 2)
			if strings.Contains(g.read(t, "trace"), "rejected") {
				t.Fatal("batch failed before post-check")
			}
		} else {
			g.assertRejected(t, 2)
		}
		if name == "swap" {
			waitForReads(t, g, 1)
			g.assertRejected(t, 2)
		}
		if driftReconcileTotal(t, "success") != 0 {
			t.Fatal("stale write counted as success")
		}
	}
	winner.assertUnchanged(t)
}

func waitForReads(t *testing.T, g *nftGate, more int) {
	t.Helper()
	count := func() int { return strings.Count(g.read(t, "trace"), "read\n") }
	target := count() + more
	driftWaitFor(t, "fresh inspection", 25*time.Second, func() bool { return count() >= target })
}
func (g *nftGate) assertRejected(t *testing.T, n int) {
	t.Helper()
	g.assertWrites(t, n)
	if trace := g.read(t, "trace"); strings.Count(trace, "rejected\n") != 1 {
		t.Fatalf("missing kernel batch rejection:\n%s", trace)
	}
}
