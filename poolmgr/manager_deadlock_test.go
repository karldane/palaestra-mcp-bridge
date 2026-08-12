package poolmgr

import (
	"sync/atomic"
	"testing"
	"time"
)

// setSpawnHTTPProcessOverride installs a test override for spawnHTTPProcess and
// returns a restore func. The atomic indirection avoids data races with any
// in-flight spawn goroutine that may still be reading the function pointer.
func setSpawnHTTPProcessOverride(fn spawnHTTPProcessFunc) func() {
	orig := spawnHTTPProcessFn.Load()
	spawnHTTPProcessFn.Store(&fn)
	return func() {
		spawnHTTPProcessFn.Store(orig)
	}
}

// stuckSpawn blocks forever until released, simulating an HTTP spawn goroutine
// that never completes (e.g. a handshake that ignores transport close).
func stuckSpawn(released *atomic.Bool) spawnHTTPProcessFunc {
	return func(pool *Pool) (*ManagedProcess, error) {
		for !released.Load() {
			time.Sleep(10 * time.Millisecond)
		}
		return spawnHTTPProcess(pool)
	}
}

// TestPoolManager_IdleGC_DoesNotBlockOnStuckHTTPPool reproduces the deadlock
// where collectIdlePools held pm.mu while calling pool.Shutdown(), and
// Shutdown() blocked forever on wg.Wait() because an HTTP pool's spawn
// goroutine was stuck. This left the pool manager permanently locked so no
// subsequent pool could ever be created.
func TestPoolManager_IdleGC_DoesNotBlockOnStuckHTTPPool(t *testing.T) {
	var released atomic.Bool
	restore := setSpawnHTTPProcessOverride(stuckSpawn(&released))
	defer restore()

	pm := NewPoolManagerWithGC("", 1, 100*time.Millisecond)
	defer pm.ShutdownAll()

	// Create an HTTP pool whose spawn goroutine blocks forever.
	pool := pm.GetOrCreateUserPoolWithTransport("stuck", "user-1", "", "http://127.0.0.1:1/mcp", 1, 1,
		nil, "streamable_http", "newline", nil)
	if pool == nil {
		t.Fatal("expected non-nil pool")
	}

	// Give GC a chance to attempt shutdown of the (now idle) stuck pool.
	time.Sleep(300 * time.Millisecond)

	// Now release the spawn and verify the manager is not deadlocked: a new
	// pool creation must succeed promptly.
	released.Store(true)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pm.GetOrCreateUserPoolWithTransport("fresh", "user-1", "", "http://127.0.0.1:1/mcp", 1, 1,
			nil, "streamable_http", "newline", nil)
	}()

	select {
	case <-done:
		// Success: pool creation completed after GC released the lock.
	case <-time.After(5 * time.Second):
		t.Fatal("pool creation blocked after idle GC ran on a stuck HTTP pool (deadlock)")
	}
}

// TestPoolManager_ShutdownAll_DoesNotBlockOnStuckHTTPPool verifies that
// ShutdownAll also releases the manager lock before waiting on pool
// goroutines, so a stuck HTTP pool cannot deadlock ShutdownAll.
func TestPoolManager_ShutdownAll_DoesNotBlockOnStuckHTTPPool(t *testing.T) {
	var released atomic.Bool
	restore := setSpawnHTTPProcessOverride(stuckSpawn(&released))
	defer restore()

	pm := NewPoolManager("", 1)
	pm.GetOrCreateUserPoolWithTransport("stuck", "user-1", "", "http://127.0.0.1:1/mcp", 1, 1,
		nil, "streamable_http", "newline", nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pm.ShutdownAll()
	}()
	released.Store(true)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ShutdownAll blocked on a stuck HTTP pool (deadlock)")
	}
}
