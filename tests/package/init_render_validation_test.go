package package_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// uciBase returns a complete, valid UCI map; tests override single options
// to present a hostile value.
func uciBase() map[string]string {
	return map[string]string{
		"enabled": "1", "queue_num": "100", "queue_maxlen": "1024",
		"hook_scope": "openwrt", "log_level": "info",
		"offload_policy": "warn", "interface": "br-lan",
		"api_host": "127.0.0.1", "api_port": "8080", "metrics_port": "9090",
	}
}

// TestInitRejectsUnsafeRenderValues pins the init script's fail-closed
// handling of free-text values that reach the rendered daemon YAML as bare
// scalars. A newline in one of them appends YAML keys the operator never
// wrote (the injected case below smuggles policy_dir, which moves the
// daemon's durable store); quotes, '#' and backslashes change how the
// scalar parses. Every one must abort the start naming the option, and no
// config may be rendered.
func TestInitRejectsUnsafeRenderValues(t *testing.T) {
	cases := []struct {
		name    string
		option  string
		value   string
		wantMsg string
	}{
		{"newline injects a key", "interface", "br-lan\npolicy_dir: /tmp/attacker", "interface"},
		{"newline injects a nested key", "api_host", "127.0.0.1\nnat:\n  enabled: true", "api_host"},
		{"double quote", "api_host", `127.0.0.1"`, "api_host"},
		{"single quote", "interface", "br-lan'", "interface"},
		{"hash", "interface", "br-lan#comment", "interface"},
		{"backslash", "interface", `br-lan\`, "interface"},
		{"dollar", "api_host", "$(reboot)", "api_host"},
		{"backtick", "api_host", "`reboot`", "api_host"},
		{"space", "interface", "br lan", "interface"},
		{"queue_maxlen not numeric", "queue_maxlen", "abc", "queue_maxlen"},
		{"queue_maxlen too large", "queue_maxlen", "65536", "queue_maxlen"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			uci := uciBase()
			uci[c.option] = c.value
			rendered, stderr, rc := renderPorts(t, uci)
			if rc == 0 {
				t.Fatalf("render accepted %s=%q and produced:\n%s", c.option, c.value, rendered)
			}
			if !strings.Contains(stderr, c.wantMsg) {
				t.Errorf("stderr does not name %q:\n%s", c.wantMsg, stderr)
			}
			if strings.TrimSpace(rendered) != "" {
				t.Errorf("a rejected value still rendered a config:\n%s", rendered)
			}
			if strings.Contains(rendered, "policy_dir") || strings.Contains(rendered, "nat:") {
				t.Errorf("injected key reached the rendered config:\n%s", rendered)
			}
		})
	}
}

// TestInitRejectsUnsafePolicyFileName covers policy_file separately: the
// helper renders an explicit value, and the file exists under that exact
// (hostile) name, so only the charset check can reject it.
func TestInitRejectsUnsafePolicyFileName(t *testing.T) {
	dir := t.TempDir()
	hostile := filepath.Join(dir, `pol"icy.yaml`)
	if err := os.WriteFile(hostile, []byte("version: 1\ndefault_action: DROP\nrules: []\n"), 0o644); err != nil {
		t.Skipf("hostile file name unsupported: %v", err)
	}
	rendered, stderr, rc := renderConfig(t, uciBase(), hostile)
	if rc == 0 {
		t.Fatalf("render accepted policy_file=%q and produced:\n%s", hostile, rendered)
	}
	if !strings.Contains(stderr, "policy_file") {
		t.Errorf("stderr does not name policy_file:\n%s", stderr)
	}
}

// TestInitRendersValidValuesUnchanged is the positive control: realistic
// values (including the IPv6 loopback host) still render the exact lines.
func TestInitRendersValidValuesUnchanged(t *testing.T) {
	uci := uciBase()
	uci["api_host"] = "::1"
	rendered, stderr, rc := renderPorts(t, uci)
	if rc != 0 {
		t.Fatalf("render rejected valid values: rc=%d stderr=%s", rc, stderr)
	}
	for _, want := range []string{
		"interface: br-lan\n",
		"api_host: ::1\n",
		"queue_maxlen: 1024\n",
		"api_port: 8080\n",
		"metrics_port: 9090\n",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered config missing %q:\n%s", want, rendered)
		}
	}
}

// TestInitRendersLegitimateValues pins the values the validators must never
// reject: Linux/OpenWrt netdev names, the host literals the daemon treats
// as loopback, realistic policy paths, and the queue_maxlen bounds. A
// rejection here is a startup regression for a working config.
func TestInitRendersLegitimateValues(t *testing.T) {
	interfaces := []string{
		"eth0", "eth0.10", "eth0.4094", "br-lan", "br-lan.5", "wlan0",
		"wlan0-1", "wlan1-2", "phy0-ap0", "pppoe-wan", "eth0:1", "lo", "tun0", "wg0", "veth0@if3",
	}
	for _, iface := range interfaces {
		uci := uciBase()
		uci["interface"] = iface
		if _, stderr, rc := renderPorts(t, uci); rc != 0 {
			t.Errorf("interface %q rejected: %s", iface, stderr)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "localhost", "192.168.1.1"} {
		uci := uciBase()
		uci["api_host"] = host
		if _, stderr, rc := renderPorts(t, uci); rc != 0 {
			t.Errorf("api_host %q rejected: %s", host, stderr)
		}
	}
	for _, q := range []string{"0", "1", "1024", "65535"} {
		uci := uciBase()
		uci["queue_maxlen"] = q
		if _, stderr, rc := renderPorts(t, uci); rc != 0 {
			t.Errorf("queue_maxlen %q rejected: %s", q, stderr)
		}
	}

	// Policy paths: characters real paths carry (- _ . digits, spaces,
	// parentheses, a leading ~). The file must exist for validate_uci, so
	// each case is a real temp file.
	dir := t.TempDir()
	shapes := []string{
		"policy.yaml", "policy-v1_2.yaml", "policy.2024.01.yaml",
		"policy with space.yaml", "policy(1).yaml",
	}
	for _, name := range shapes {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("version: 1\ndefault_action: DROP\nrules: []\n"), 0o644); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if _, stderr, rc := renderConfig(t, uciBase(), p); rc != 0 {
			t.Errorf("policy_file %q rejected: %s", p, stderr)
		}
	}
}

// TestInitQueueMaxlenZeroKeepsWorking pins the one value the first cut of
// the validator rejected but the daemon accepts: 0 means "use the default
// 1024" (internal/config/config.go: `if f.QueueMaxlen != 0`), so it must
// keep rendering and the daemon keeps starting.
func TestInitQueueMaxlenZeroKeepsWorking(t *testing.T) {
	uci := uciBase()
	uci["queue_maxlen"] = "0"
	rendered, stderr, rc := renderPorts(t, uci)
	if rc != 0 {
		t.Fatalf("queue_maxlen 0 rejected: %s", stderr)
	}
	if !strings.Contains(rendered, "queue_maxlen: 0\n") {
		t.Errorf("rendered config does not carry queue_maxlen: 0:\n%s", rendered)
	}
}

// TestInitValidationSurvivesBusyBoxTr pins the control-character check to
// behaviour the target actually has. The daemon starts from a BusyBox init
// script, and BusyBox tr does not implement POSIX classes: `tr -d
// '[:cntrl:]'` deletes the literal characters [, :, c, n, t, r, l, ]
// instead of the control bytes, so a class-based check rejects every
// realistic policy path on OpenWrt while passing on the CI host's GNU tr.
// Found on the v0.2.10 lab: the packaged `/etc/goshisen/policy.yaml` was
// refused at start. The run below shims `tr` to fail on a SET carrying
// "[:" — BusyBox cannot honour one — so a reintroduced class-based check
// fails this test.
func TestInitValidationSurvivesBusyBoxTr(t *testing.T) {
	shim := t.TempDir()
	trShim := "#!/bin/sh\n" +
		`case "$2" in *"[:"*) echo "tr: POSIX character classes are not supported" >&2; exit 1 ;; esac` + "\n" +
		"exec /usr/bin/tr \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shim, "tr"), []byte(trShim), 0o755); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policy, []byte("version: 1\ndefault_action: DROP\nrules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rendered, stderr, rc := renderConfigPath(t, uciBase(), policy, shim+":/usr/bin:/bin")
	if rc != 0 {
		t.Fatalf("render refused a clean policy path when tr cannot handle a POSIX class (BusyBox): %s", stderr)
	}
	if !strings.Contains(rendered, "policy_file: "+policy+"\n") {
		t.Errorf("rendered config does not carry the policy path %q:\n%s", policy, rendered)
	}
}
