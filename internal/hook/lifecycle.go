package hook

import (
	"context"
	"fmt"
	"net"
	"time"
)

// LockWriter uses a Linux abstract socket, scoped to this network namespace.
// The kernel releases the name even on a crash. Only cooperating writers are
// serialized. In particular this does not exclude an external nft invocation.
func LockWriter() (*net.UnixConn, error) {
	lock, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "@goshisen.hook.writer", Net: "unixgram"})
	if err != nil {
		return nil, fmt.Errorf("hook: cannot acquire inet goshisen writer lock (stop the daemon before cleanup): %w", err)
	}
	return lock, nil
}

func inspectCurrent(ctx context.Context) (HookState, uint64, error) {
	text, err := ListRulesetContext(ctx)
	if err != nil {
		return HookUnverifiable, 0, fmt.Errorf("hook: cannot inspect inet goshisen: %.512w", err)
	}
	state, detail, h := InspectHook(text, Ruleset{})
	if state == HookConflict || state == HookUnverifiable {
		return state, 0, fmt.Errorf("hook: %s: refusing to write table inet goshisen (%s). Verify ownership offline before retrying", state, detail)
	}
	return state, h, nil
}

// Cleanup refuses while a daemon could still reconcile. Only an observed
// absence is an idempotent success. A stale handle causes a strict failure.
func Cleanup() error {
	lock, err := LockWriter()
	if err != nil {
		return err
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	state, h, err := inspectCurrent(ctx)
	if err != nil || state == HookAbsent {
		return err
	}
	pre, handle, err := inspectCurrent(ctx)
	if err != nil {
		return err
	}
	if state != pre || handle != h {
		return fmt.Errorf("hook: inet goshisen changed during cleanup, reinspect before retrying")
	}
	return applyBatch(ctx, fmt.Sprintf("delete table inet handle %d\n", h))
}

const exclusiveCreate = "create table inet " + Table + "\n"

const guardProgram = exclusiveCreate + `table inet goshisen {
 chain forward {
  comment "goshisen:boot-v1"
  type filter hook forward priority filter; policy drop;
 }
}
`

// Guard creates the early boot drop chain only on verified absence. Repeat
// starts may observe an existing owned table even while the daemon is live.
func Guard() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lock, lockErr := LockWriter()
	if lockErr == nil {
		defer lock.Close()
	}
	state, _, err := inspectCurrent(ctx)
	if err != nil || state != HookAbsent {
		return err
	}
	if lockErr != nil {
		return lockErr
	}
	if err := applyBatch(ctx, guardProgram); err != nil {
		return err
	}
	text, err := ListRulesetContext(ctx)
	if err != nil {
		return err
	}
	tbl, err := parseAppTable(text)
	if err != nil || tbl == nil || !tbl.bootGuard() {
		return fmt.Errorf("hook: cannot verify inet goshisen boot guard, forwarding protection unconfirmed")
	}
	return nil
}
