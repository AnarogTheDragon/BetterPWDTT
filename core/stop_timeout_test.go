package core

import (
	"context"
	"testing"
	"time"
)

func TestCoreStopTimeoutCleanExit(t *testing.T) {
	c := New(Config{})
	ctx, cancel := context.WithCancel(context.Background())
	c.ctx = ctx
	c.cancel = cancel

	exited := make(chan struct{})
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		<-ctx.Done()
		close(exited)
	}()

	start := time.Now()
	if ok := c.StopTimeout(500 * time.Millisecond); !ok {
		t.Fatal("expected StopTimeout to return true when worker honors ctx cancellation")
	}
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("StopTimeout took too long for clean exit: %v", elapsed)
	}
	select {
	case <-exited:
	default:
		t.Fatal("expected worker goroutine to have exited")
	}
}

func TestCoreStopTimeoutBoundedOnStuckWorker(t *testing.T) {
	c := New(Config{})
	ctx, cancel := context.WithCancel(context.Background())
	c.ctx = ctx
	c.cancel = cancel

	release := make(chan struct{})
	defer close(release)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		<-release
	}()

	start := time.Now()
	if ok := c.StopTimeout(60 * time.Millisecond); ok {
		t.Fatal("expected StopTimeout to return false when worker refuses to exit")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("StopTimeout exceeded bound on stuck worker: %v", elapsed)
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("expected StopTimeout to cancel session context even when worker is stuck")
	}
}
