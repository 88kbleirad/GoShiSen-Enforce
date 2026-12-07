package api

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/metrics"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/policy"
	"github.com/88kbleirad/GoShiSen-Enforce/internal/store"
)

// warnCount returns how many warn records the test logger captured.
func (l *testLogger) warnCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, ln := range l.lines {
		if strings.HasPrefix(ln, "warn|") {
			n++
		}
	}
	return n
}

func newServerForHost(t *testing.T, host string, log *testLogger) *Server {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Host:    host,
		Port:    0,
		Token:   testToken,
		Store:   st,
		King:    policy.NewKing(),
		Metrics: metrics.New(),
		Log:     log,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// TestWarnIfExposedOnlyBeyondLoopback asserts that the startup warning is
// emitted exactly once when the listener is bound beyond loopback and never
// for the loopback forms the configuration accepts.
func TestWarnIfExposedOnlyBeyondLoopback(t *testing.T) {
	cases := []struct {
		host string
		want int
	}{
		{"127.0.0.1", 0},
		{"127.0.0.42", 0},
		{"::1", 0},
		{"localhost", 0},
		{"", 0}, // defaults to 127.0.0.1 in New
		{"0.0.0.0", 1},
	}
	for _, tc := range cases {
		name := "host=" + tc.host
		if tc.host == "" {
			name = "host=empty"
		}
		t.Run(name, func(t *testing.T) {
			l := &testLogger{}
			srv := newServerForHost(t, tc.host, l)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ctx) }()
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
				}
			})

			// Wait for the listener (same seam as fixture.serve) instead of
			// a fixed sleep; surface a bind error rather than hanging.
			deadline := time.Now().Add(5 * time.Second)
			for strings.HasSuffix(srv.Addr(), ":0") {
				select {
				case err := <-done:
					t.Fatalf("serve exited before binding: %v", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("api server did not bind within 5s")
				}
				time.Sleep(2 * time.Millisecond)
			}

			// A request must not add a second warning: exactly one per startup.
			host, port, err := net.SplitHostPort(srv.Addr())
			if err != nil {
				t.Fatal(err)
			}
			if host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			resp, err := http.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
			if err != nil {
				t.Fatalf("healthz: %v", err)
			}
			resp.Body.Close()

			if got := l.warnCount(); got != tc.want {
				t.Fatalf("warn count = %d, want %d; log:\n%s", got, tc.want, strings.Join(l.lines, "\n"))
			}
			if tc.want == 1 {
				for _, want := range []string{"non-loopback", "require_token_for_reads", "metrics_token_required", "rate limited per source"} {
					if !l.contains(want) {
						t.Errorf("warning does not mention %q; log:\n%s", want, strings.Join(l.lines, "\n"))
					}
				}
			}
		})
	}
}
