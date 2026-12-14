// OpenWrt package upgrade-behavior tests (issue #57).
//
// These run without root or an SDK and pin the two fixes:
//  1. The postinst body must perform a controlled restart on upgrade
//     (PKG_UPGRADE=1) so the new daemon binary actually runs, and
//     must NOT restart on a fresh install or when the service is
//     disabled (a disabled service has no daemon to restart).
//  2. goshisen-boot start must be idempotent: when the app-owned
//     table/chain already exists (installed by the running daemon
//     with a different declaration) it must NOT try to re-add the
//     chain (which errors) and must NOT delete/replace it (which
//     would open the fail-open window).
//
// The postinst body is tested by rendering it into a script and
// rewriting the absolute /etc/init.d paths to a sandboxed root with
// fake init scripts that record the commands they receive.
package package_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// postinstBody extracts the Package/goshisen/postinst body from the
// openwrt Makefile, dropping the `define ... endef` wrapper and Make
// `$$` escapes, returning ready-to-run shell.
func postinstBody(t *testing.T) string {
	t.Helper()
	mk, err := os.ReadFile(filepath.Join(repoRoot(t), "openwrt", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(mk)
	start := strings.Index(s, "define Package/goshisen/postinst")
	if start < 0 {
		t.Fatal("Package/goshisen/postinst not found in openwrt/Makefile")
	}
	start = strings.Index(s[start:], "\n") + start + 1
	end := strings.Index(s[start:], "endef")
	if end < 0 {
		t.Fatal("endef not found after Package/goshisen/postinst")
	}
	body := s[start : start+end]
	// Make `$${...}` -> `${...}` for shell.
	body = strings.ReplaceAll(body, "$$", "$")
	return body
}

// upTestEnv builds a sandbox with fake init scripts and a fake rc.d,
// returning the root path plus a log path that records invocations.
func upTestEnv(t *testing.T) (root, logPath string) {
	t.Helper()
	root = t.TempDir()
	initd := filepath.Join(root, "etc", "init.d")
	if err := os.MkdirAll(initd, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(root, "calls.log")
	fake := `#!/bin/sh
if [ "$1" = "enabled" ]; then
  [ -L "$GOSHISEN_RC_DIR/S90goshisen" ] && exit 0
  exit 1
fi
echo "$0:$1" >> "$GOSHISEN_TEST_LOG"
exit 0
`
	for _, name := range []string{"goshisen", "goshisen-boot"} {
		p := filepath.Join(initd, name)
		if err := os.WriteFile(p, []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rc := filepath.Join(root, "etc", "rc.d")
	if err := os.MkdirAll(rc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../init.d/goshisen", filepath.Join(rc, "S90goshisen")); err != nil {
		t.Fatal(err)
	}
	// `enabled` is implemented by rc.common as a check of the rc.d
	// symlinks. Our fake init scripts must support `enabled`; the
	// body calls `<initd>/goshisen enabled`. Provide that in the fake.
	return root, logPath
}

func runUpBody(t *testing.T, body, sandboxRoot, logPath, pkgUpgrade string) (string, error) {
	t.Helper()
	// Rewrite absolute /etc/init.d paths to the sandbox, preserving
	// the semantics of the body (which always uses the absolute path).
	rendered := strings.ReplaceAll(body, "/etc/init.d/goshisen",
		filepath.Join(sandboxRoot, "etc", "init.d", "goshisen"))
	rendered = strings.ReplaceAll(rendered, "/etc/init.d/goshisen-boot",
		filepath.Join(sandboxRoot, "etc", "init.d", "goshisen-boot"))
	script := "export PKG_UPGRADE=" + pkgUpgrade + "\n" +
		"default_postinst() { :; }\n" +
		rendered + "\n"
	scriptPath := filepath.Join(sandboxRoot, "post-upgrade.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", scriptPath)
	cmd.Env = append(os.Environ(),
		"GOSHISEN_TEST_LOG="+logPath,
		"GOSHISEN_RC_DIR="+filepath.Join(sandboxRoot, "etc", "rc.d"),
		"PATH=/usr/bin:/bin",
		"PKG_UPGRADE="+pkgUpgrade,
		"IPKG_INSTROOT=",
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readCalls(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		return nil
	}
	var calls []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			calls = append(calls, line)
		}
	}
	return calls
}

func TestPostinstRestartsOnUpgradeWhenEnabled(t *testing.T) {
	root, log := upTestEnv(t)
	body := postinstBody(t)
	if _, err := runUpBody(t, body, root, log, "1"); err != nil {
		t.Fatalf("post-upgrade body failed: %v", err)
	}
	calls := readCalls(t, log)
	found := false
	for _, c := range calls {
		if strings.HasSuffix(c, ":restart") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected goshisen restart on enabled upgrade, calls: %v", calls)
	}
}

func TestPostinstNoRestartOnFreshInstall(t *testing.T) {
	root, log := upTestEnv(t)
	body := postinstBody(t)
	// Fresh install: PKG_UPGRADE unset (empty).
	if _, err := runUpBody(t, body, root, log, ""); err != nil {
		t.Fatalf("postinst body failed: %v", err)
	}
	for _, c := range readCalls(t, log) {
		if strings.HasSuffix(c, ":restart") {
			t.Fatalf("restart must not run on fresh install: %v", c)
		}
	}
}

func TestPostinstNoRestartWhenDisabled(t *testing.T) {
	root, log := upTestEnv(t)
	body := postinstBody(t)
	// Disabled: remove the rc.d symlink so `enabled` fails.
	if err := os.Remove(filepath.Join(root, "etc", "rc.d", "S90goshisen")); err != nil {
		t.Fatal(err)
	}
	if _, err := runUpBody(t, body, root, log, "1"); err != nil {
		t.Fatalf("post-upgrade body failed: %v", err)
	}
	for _, c := range readCalls(t, log) {
		if strings.HasSuffix(c, ":restart") {
			t.Fatalf("restart must not run when service disabled: %v", c)
		}
	}
}

// S12 delegates the atomic decision to the CLI. A disabled install must
// leave forwarding alone and a failed guard must surface to the operator.
func TestBootGuardLifecycle(t *testing.T) {
	guard := readPackagedFile(t, filepath.Join("etc", "init.d", "goshisen-boot"))
	guard = strings.ReplaceAll(guard, "/usr/sbin/goshisen", "run_cli")
	for _, tc := range []struct {
		name                string
		enabled, fail, want string
	}{
		{"disabled", "1", "0", ""}, {"enabled", "0", "0", "hook guard\nhook guard\n"}, {"conflict", "0", "1", "hook guard\nconflict\ngoshisen-boot: conflict\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", guard+`
service_enabled() { return "$enabled"; }
run_cli() { echo "$*" >> "$log"; if [ "$fail" = 1 ]; then echo conflict; return 1; fi; }
logger() { echo "$5"; }
start && start
`)
			// The guard captures the command's output, so record calls independently.
			log := filepath.Join(t.TempDir(), "calls")
			cmd.Env = []string{"enabled=" + tc.enabled, "fail=" + tc.fail, "log=" + log}
			out, err := cmd.CombinedOutput()
			calls, _ := os.ReadFile(log)
			if (err != nil) != (tc.fail == "1") || string(calls)+string(out) != tc.want {
				t.Fatalf("calls=%q output=%q err=%v", calls, out, err)
			}
		})
	}
}

func TestStopBeforeHookCleanup(t *testing.T) {
	lib := readPackagedFile(t, filepath.Join("lib", "goshisen-lifecycle.sh"))
	lib = strings.NewReplacer("/etc/init.d/goshisen ", "service ", "/usr/sbin/goshisen ", "run_cli ").Replace(lib)
	for _, tc := range []struct {
		name, stop, cleanup, want string
		fail                      bool
	}{
		{"owned", "0", "0", "stop\nhook cleanup\n", false},
		{"still running", "1", "0", "stop\n", true},
		{"foreign", "0", "1", "stop\nhook cleanup\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", lib+`
service() { echo "$*"; return "$stop"; }
run_cli() { echo "$*"; return "$cleanup"; }
goshisen_stop_and_cleanup
`)
			cmd.Env = []string{"stop=" + tc.stop, "cleanup=" + tc.cleanup}
			out, err := cmd.Output()
			if (err != nil) != tc.fail || string(out) != tc.want {
				t.Fatalf("operations=%q err=%v", out, err)
			}
		})
	}
}
