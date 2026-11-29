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
		{"queue_maxlen zero", "queue_maxlen", "0", "queue_maxlen"},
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
