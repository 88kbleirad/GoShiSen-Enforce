package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadBodyWithPolicy loads a config whose policy_file points at a real
// policy, so the error reported is the one under test.
func loadBodyWithPolicy(t *testing.T, body string) (*Options, error) {
	t.Helper()
	pol := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(pol, []byte("version: 1\ndefault_action: DROP\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "goshisen.yaml")
	if err := os.WriteFile(p, []byte("policy_file: "+pol+"\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p, func(string) (string, bool) { return "", false }, Overrides{})
}

// TestLoadMergeKeyPortPresence pins that api_port/metrics_port supplied
// through a `<<` merge count as explicitly set. Presence gates the
// documented "an explicit 0 disables the listener" contract, so a merged 0
// that decoded but left the flag false would silently keep the default
// listener bound.
func TestLoadMergeKeyPortPresence(t *testing.T) {
	o, err := loadBodyWithPolicy(t, "<<: {api_port: 0, metrics_port: 0}\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if o.APIPort != 0 || o.MetricsPort != 0 {
		t.Errorf("ports = %d/%d, want 0/0 (merged explicit 0)", o.APIPort, o.MetricsPort)
	}
	if got := o.Source("api_port"); got != "file" {
		t.Errorf("api_port source = %q, want file", got)
	}
	if got := o.Source("metrics_port"); got != "file" {
		t.Errorf("metrics_port source = %q, want file", got)
	}
}

// TestLoadMergeKeysAccepted pins the YAML merge key forms yaml.v3 supports
// (a mapping, an alias to one, or a sequence of either). A hand-written
// reflective strict check that iterates mapping keys would report
// `unknown setting "<<"` and reject configs that loaded on every release.
// The alias forms live under `nat` because `nat` is the only mapping the
// root schema has (an anchor needs a key to hang on).
func TestLoadMergeKeysAccepted(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantLog   string
		wantQueue int
	}{
		{"mapping", "<<: {log_level: info}\n", "info", 1024},
		{"sequence of mappings", "<<: [{log_level: debug}, {queue_maxlen: 2048}]\n", "debug", 2048},
		{"alias under a nested mapping",
			"nat:\n  <<: &base\n    enabled: true\n  masquerade:\n    <<: *base\n    out_iface: eth0\n",
			"info", 1024},
		{"sequence of aliases",
			"nat:\n  <<: &base\n    enabled: true\n  masquerade:\n    <<: [*base]\n    out_iface: eth0\n",
			"info", 1024},
		{"explicit key wins over the merge", "<<: {log_level: info}\nlog_level: debug\n", "debug", 1024},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o, err := loadBodyWithPolicy(t, c.body)
			if err != nil {
				t.Fatalf("Load rejected a merge-key config: %v\n--- config ---\n%s", err, c.body)
			}
			if o.LogLevel != c.wantLog {
				t.Errorf("LogLevel = %q, want %q", o.LogLevel, c.wantLog)
			}
			if o.QueueMaxlen != c.wantQueue {
				t.Errorf("QueueMaxlen = %d, want %d", o.QueueMaxlen, c.wantQueue)
			}
		})
	}
}

// TestLoadMergeKeysStillStrict pins the other half of the library's
// behaviour: an unknown key inside a merge is an error (yaml.v3 validates
// merged mappings too), and a scalar or sequence of scalars cannot be a
// merge value.
func TestLoadMergeKeysStillStrict(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unknown key in a mapping merge", "<<: {lgo_level: debug}\n", `unknown setting "lgo_level"`},
		{"unknown key in a nested merge", "nat:\n  <<: {enabld: true}\n", `unknown setting "nat.enabld"`},
		{"unknown key in an alias merge",
			"nat:\n  <<: &base\n    enabled: true\n  masquerade:\n    <<: *base\n    out_ifac: eth0\n",
			`unknown setting "nat.masquerade.out_ifac"`},
		{"unknown key in a sequence merge", "<<: [{log_level: info}, {bogus: 1}]\n", `unknown setting "bogus"`},
		{"scalar merge value", "<<: nope\n", "merge key \"<<\" at line 2 must be a mapping"},
		{"sequence of scalars", "<<: [nope, also_nope]\n", "merge key \"<<\" at line 2 must be a mapping"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadBodyWithPolicy(t, c.body)
			if err == nil {
				t.Fatalf("Load accepted an invalid merge config:\n%s", c.body)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not contain %q", err, c.want)
			}
		})
	}
}

// TestLoadUnknownSettingNamesLine keeps the error actionable: it names the
// setting and where it is.
func TestLoadUnknownSettingNamesLine(t *testing.T) {
	_, err := loadBodyWithPolicy(t, "log_level: info\nlgo_level: debug\n")
	if err == nil {
		t.Fatal("Load accepted an unknown setting")
	}
	if !strings.Contains(err.Error(), `unknown setting "lgo_level"`) {
		t.Errorf("error %q does not name the setting", err)
	}
	if !strings.Contains(err.Error(), "(line 3)") {
		t.Errorf("error %q does not name the line", err)
	}
}
