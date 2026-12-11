package packet

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/88kbleirad/GoShiSen-Enforce/internal/safefile"
)

// QueueStats is a snapshot of the kernel's per-queue statistics exposed
// by /proc/net/netfilter/nfnetlink_queue (one line per bound queue).
//
// The kernel's seq_show format (nfqnl_seq_show in nfnetlink_queue.c):
//
//	%5u %6u %5u %1u %5u %5u %5u %8u %2d
//	queue_num peer_portid queue_total copy_mode copy_range
//	queue_dropped queue_user_dropped id_sequence 1
//
// Interpretation:
//   - Dropped counts packets the kernel failed to deliver to userspace
//     because the queue was full (queue_maxlen reached). The packet is
//     dropped by the kernel — fail-closed by construction (the queue
//     is never configured with NFQA_CFG_F_FAIL_OPEN).
//   - UserDropped counts packets dropped when the netlink unicast to
//     the userspace socket failed (no listener / socket error). Also a
//     kernel drop.
type QueueStats struct {
	QueueNum    uint16
	Total       uint32 // currently queued packets
	Dropped     uint32 // queue full at enqueue time
	UserDropped uint32 // unicast to the peer failed
	Sequence    uint32 // last assigned packet id
}

// ParseLine parses one line of /proc/net/netfilter/nfnetlink_queue.
// It returns ok=false for lines that are not numeric (header, padding)
// or that have the wrong field count.
func ParseLine(line string) (QueueStats, bool) {
	fields := strings.Fields(line)
	if len(fields) != 9 {
		return QueueStats{}, false
	}
	nums := make([]uint64, len(fields))
	for i, f := range fields {
		n, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return QueueStats{}, false
		}
		nums[i] = n
	}
	return QueueStats{
		QueueNum:    uint16(nums[0]), // #nosec G115 -- queue id is a u16 in the NFQUEUE UAPI
		Total:       uint32(nums[2]), // #nosec G115 -- kernel prints %u fields, so the value is <= 2^32-1
		Dropped:     uint32(nums[5]), // #nosec G115 -- same %u field (see the format note above)
		UserDropped: uint32(nums[6]), // #nosec G115 -- same %u field (see the format note above)
		Sequence:    uint32(nums[7]), // #nosec G115 -- same %u field (see the format note above)
	}, true
}

// ParseAllQueueStats parses the whole proc file and returns one entry per queue
// number present, so a caller can account for more than one bound queue: the
// daemon binds queue N for IPv4 and queue N+1 for IPv6 (see internal/hook). A
// repeated queue number replaces the earlier line. Lines that are not well
// formed are ignored, and a queue that is absent is simply absent from the map
// — that is a normal state (not bound yet, or unbound again), not an error.
func ParseAllQueueStats(content string) map[int]QueueStats {
	out := map[int]QueueStats{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		st, ok := ParseLine(line)
		if !ok {
			continue
		}
		out[int(st.QueueNum)] = st
	}
	return out
}

// ReadAllQueueStats reads /proc/net/netfilter/nfnetlink_queue once and returns
// every queue's stats. A missing or unreadable file is an error so callers can
// degrade silently (the kernel does not support queue stats); a missing queue
// entry is not an error.
func ReadAllQueueStats(path string) (map[int]QueueStats, error) {
	// Bounded, fail-fast read (internal/safefile): /proc entries are regular
	// files, but the path is operator-visible and the same defect class as
	// the v0.2.7 anomaly sweep (a non-regular file such as a FIFO would block
	// in open(), a device would stream without EOF) applies here too.
	data, err := safefile.ReadBounded(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return ParseAllQueueStats(string(data)), nil
}
