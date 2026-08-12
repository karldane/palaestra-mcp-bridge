package poolmgr

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestPool_Shutdown_BoundedWhenSpawnStuck verifies that Shutdown returns within
// a bounded time even when a spawn goroutine never completes. This is the
// defence-in-depth that keeps the pool manager from deadlocking on a stuck
// HTTP spawn (previously wg.Wait() blocked forever).
func TestPool_Shutdown_BoundedWhenSpawnStuck(t *testing.T) {
	var released atomic.Bool
	restore := setSpawnHTTPProcessOverride(stuckSpawn(&released))
	defer restore()

	origWait := shutdownWait
	shutdownWait = 300 * time.Millisecond
	defer func() { shutdownWait = origWait }()

	pool := NewPoolWithHTTP("stuck", "http://127.0.0.1:1/mcp", nil, nil)
	// Give the stuck spawn a moment to start, then attempt shutdown.
	time.Sleep(50 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pool.Shutdown()
	}()

	select {
	case <-done:
		// Shutdown returned without deadlocking.
	case <-time.After(5 * time.Second):
		t.Fatal("Pool.Shutdown blocked forever on a stuck spawn goroutine")
	}

	// Release the stuck spawn so the goroutine can exit cleanly.
	released.Store(true)
	time.Sleep(50 * time.Millisecond)
}
