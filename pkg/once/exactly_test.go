package once

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/penguinpowernz/scanban/pkg/scan"
)

// reset clears the package-level state so tests are independent.
func reset() {
	mu.Lock()
	defer mu.Unlock()
	ring = [windowSize]string{}
	head = 0
	count = 0
	seen = make(map[string]bool)
}

func handle(line string) *scan.Context {
	c := &scan.Context{Line: line}
	Handle(c)
	return c
}

func TestFirstSightPasses(t *testing.T) {
	reset()
	if c := handle("hello"); !c.OK() {
		t.Fatalf("expected first sight to pass, got %v", c.GetError())
	}
}

func TestDuplicateRejected(t *testing.T) {
	reset()
	handle("hello")
	c := handle("hello")
	if c.OK() {
		t.Fatal("expected duplicate to be rejected")
	}
	if got := c.Error(); got != "already seen" {
		t.Fatalf("error = %q, want %q", got, "already seen")
	}
}

func TestDistinctLinesPass(t *testing.T) {
	reset()
	for i := 0; i < 10; i++ {
		if c := handle(fmt.Sprintf("line %d", i)); !c.OK() {
			t.Fatalf("line %d rejected: %v", i, c.GetError())
		}
	}
}

func TestWindowEviction(t *testing.T) {
	reset()
	handle("oldest")
	handle("second")
	// 48 more distinct lines fill the window to 50 entries total.
	for i := 0; i < windowSize-2; i++ {
		handle(fmt.Sprintf("filler %d", i))
	}
	// Window is full but nothing evicted yet: both still rejected would evict
	// nothing, so check "second" without disturbing state (duplicates don't insert).
	if c := handle("second"); c.OK() {
		t.Fatal("line inside the window should be rejected")
	}
	if c := handle("oldest"); c.OK() {
		t.Fatal("oldest line is still inside a full window and should be rejected")
	}
	// One more distinct line evicts "oldest" only.
	handle("extra")
	if c := handle("second"); c.OK() {
		t.Fatal("second should still be inside the window")
	}
	if c := handle("oldest"); !c.OK() {
		t.Fatalf("oldest should be accepted again after eviction: %v", c.GetError())
	}
}

func TestEvictionAfterFiftyOthers(t *testing.T) {
	reset()
	handle("first")
	for i := 0; i < windowSize; i++ {
		handle(fmt.Sprintf("other %d", i))
	}
	if c := handle("first"); !c.OK() {
		t.Fatalf("first should be accepted again after 50 others: %v", c.GetError())
	}
}

func TestConcurrent(t *testing.T) {
	reset()
	const workers = 20
	var passed int32
	var wg sync.WaitGroup
	// All workers submit the same line: exactly one must pass.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if handle("same line").OK() {
				atomic.AddInt32(&passed, 1)
			}
		}()
	}
	wg.Wait()
	if passed != 1 {
		t.Fatalf("%d goroutines passed the same line, want 1", passed)
	}

	// Distinct lines from many goroutines all pass (fewer than the window).
	reset()
	passed = 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if handle(fmt.Sprintf("distinct %d", i)).OK() {
				atomic.AddInt32(&passed, 1)
			}
		}(i)
	}
	wg.Wait()
	if passed != workers {
		t.Fatalf("%d distinct lines passed, want %d", passed, workers)
	}
}
