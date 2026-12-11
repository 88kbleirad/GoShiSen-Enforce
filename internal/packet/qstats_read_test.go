package packet

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The queue-stats path is operator-visible and previously used an unbounded
// os.ReadFile: a FIFO blocked in open() forever, a device streamed without
// EOF. ReadAllQueueStats must fail closed, promptly, for every non-regular file
// and for oversized input (same defect class as the v0.2.7 anomaly sweep).

// 9 numeric fields per line; both NFQUEUE instances the daemon binds, 42 for
// IPv4 and 43 for IPv6 (see internal/hook).
const qstatsFixture = "  42   12345   2   2   65535   12   3   4567   1\n" +
	"  43   12346   0   2   65535    0   9   4568   1\n"

func TestReadAllQueueStatsParsesEveryQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nfnetlink_queue")
	if err := os.WriteFile(path, []byte(qstatsFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := ReadAllQueueStats(path)
	if err != nil {
		t.Fatalf("regular file: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("queues = %d, want 2 (%v)", len(all), all)
	}
	v4, ok := all[42]
	if !ok {
		t.Fatalf("queue 42 (IPv4) missing: %v", all)
	}
	if v4.Dropped != 12 || v4.UserDropped != 3 {
		t.Fatalf("queue 42 = %+v, want Dropped=12 UserDropped=3", v4)
	}
	v6, ok := all[43]
	if !ok {
		t.Fatalf("queue 43 (IPv6) missing: %v", all)
	}
	if v6.UserDropped != 9 {
		t.Fatalf("queue 43 = %+v, want UserDropped=9", v6)
	}
}

func TestReadAllQueueStatsMissingFileFailsClosed(t *testing.T) {
	if _, err := ReadAllQueueStats(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("missing file must return an error (callers degrade silently)")
	}
}

func TestReadAllQueueStatsRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadAllQueueStats(path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO must be rejected")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadAllQueueStats blocked on a FIFO (unbounded read regression)")
	}
}

func TestReadAllQueueStatsRejectsDirectory(t *testing.T) {
	if _, err := ReadAllQueueStats(t.TempDir()); err == nil {
		t.Fatal("directory must be rejected")
	}
}

func TestReadAllQueueStatsRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "huge")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// one byte over the cap, written sparsely enough to stay cheap
	if err := f.Truncate(int64(16<<20) + 1); err != nil {
		f.Close()
		t.Skipf("truncate unsupported: %v", err)
	}
	f.Close()
	if _, err := ReadAllQueueStats(path); err == nil {
		t.Fatal("file over the size cap must be rejected")
	}
}
