package scan

import (
	"testing"
	"time"
)

func TestContextErrors(t *testing.T) {
	c := &Context{}
	if !c.OK() {
		t.Fatal("new context should be OK")
	}
	if c.GetError() != nil {
		t.Fatalf("unexpected error %v", c.GetError())
	}

	c.Err("boom")
	if c.OK() {
		t.Fatal("context with error should not be OK")
	}
	if c.Error() != "boom" {
		t.Fatalf("Error() = %q, want boom", c.Error())
	}
	if err := c.GetError(); err == nil || err.Error() != "boom" {
		t.Fatalf("GetError() = %v, want boom", err)
	}

	c.Err("second")
	if c.Error() != "second" {
		t.Fatalf("Err should replace the error, got %q", c.Error())
	}
}

func TestReleaseTimeForever(t *testing.T) {
	c := &Context{BanForever: true, BanFor: time.Hour}
	if rt := c.ReleaseTime(); !rt.IsZero() {
		t.Fatalf("forever ban should release at zero time, got %v", rt)
	}
}

func TestReleaseTimeBanFor(t *testing.T) {
	c := &Context{BanFor: time.Hour}
	before := time.Now()
	rt := c.ReleaseTime()
	after := time.Now()
	if rt.Before(before.Add(time.Hour)) || rt.After(after.Add(time.Hour)) {
		t.Fatalf("release time %v not within [%v, %v] + 1h", rt, before, after)
	}
}
