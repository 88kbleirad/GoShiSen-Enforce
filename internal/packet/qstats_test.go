package packet

import "testing"

const sampleQueueStats = ` 0.0 00000001 00000002 00000000 2 65535 0 0 0 0 0 0
  0.0 00000001 00000002 00000000 2 65535 0 0 0 0 0 0
  7   12345   3   2   65535   0   0   0   1
  0   12345   2   2   65535   12   3   4567   1
`

// Both configured NFQUEUE instances appear in the file; the parser must return
// one entry per queue so the daemon can account for IPv4 (queue N) and IPv6
// (queue N+1) independently.
func TestParseAllQueueStatsEveryQueue(t *testing.T) {
	all := ParseAllQueueStats(sampleQueueStats)
	if len(all) != 2 {
		t.Fatalf("queues = %d, want 2 (%v)", len(all), all)
	}
	zero, ok := all[0]
	if !ok {
		t.Fatalf("queue 0 missing: %v", all)
	}
	if zero.Total != 2 || zero.Dropped != 12 || zero.UserDropped != 3 || zero.Sequence != 4567 {
		t.Errorf("queue 0 = %+v, want Total=2 Dropped=12 UserDropped=3 Sequence=4567", zero)
	}
	seven, ok := all[7]
	if !ok {
		t.Fatalf("queue 7 missing: %v", all)
	}
	if seven.Total != 3 || seven.Dropped != 0 {
		t.Errorf("queue 7 = %+v, want Total=3 Dropped=0", seven)
	}
}

// A queue that is not bound yet is simply absent — not an error, and not a
// zero-valued entry that would look like a counter reset.
func TestParseAllQueueStatsMissingQueueIsAbsent(t *testing.T) {
	all := ParseAllQueueStats("  3   12345   2   2   65535   12   3   4567   1\n")
	if _, ok := all[0]; ok {
		t.Fatalf("queue 0 must not be fabricated: %v", all)
	}
	if _, ok := all[4]; ok {
		t.Fatalf("queue 4 must not be fabricated: %v", all)
	}
	if st, ok := all[3]; !ok || st.Dropped != 12 {
		t.Fatalf("queue 3 = %+v (ok=%v), want Dropped=12", st, ok)
	}
}

func TestParseAllQueueStatsRepeatedQueueKeepsLast(t *testing.T) {
	content := "  1   12345   2   2   65535   12   3   4567   1\n" +
		"  1   12345   4   2   65535   99   7   9999   1\n"
	all := ParseAllQueueStats(content)
	if len(all) != 1 {
		t.Fatalf("queues = %d, want 1 (%v)", len(all), all)
	}
	if st := all[1]; st.Dropped != 99 || st.UserDropped != 7 || st.Sequence != 9999 {
		t.Fatalf("queue 1 = %+v, want the later line (Dropped=99 UserDropped=7 Sequence=9999)", st)
	}
}

func TestParseAllQueueStatsEmpty(t *testing.T) {
	if all := ParseAllQueueStats(""); len(all) != 0 {
		t.Fatalf("empty content parsed to %v, want no queues", all)
	}
	if all := ParseAllQueueStats("header\n\n"); len(all) != 0 {
		t.Fatalf("non-numeric content parsed to %v, want no queues", all)
	}
}

func TestParseLineRejectsNonNumeric(t *testing.T) {
	for _, line := range []string{
		"header line",
		"  0   12345   3   2   65535   nope   0   0   1",
		"  0   12345   3",
		"",
	} {
		if _, ok := ParseLine(line); ok {
			t.Errorf("ParseLine(%q) = ok, want not ok", line)
		}
	}
}
