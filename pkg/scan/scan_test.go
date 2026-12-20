package scan

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

type fakeEngine struct{ name string }

func (f *fakeEngine) Handle(*Context) {}

// fakeTail emits the given lines then closes the channel, like a finished source.
func fakeTail(lines ...string) func(context.Context, chan string) {
	return func(ctx context.Context, ch chan string) {
		defer close(ch)
		for _, l := range lines {
			select {
			case ch <- l:
			case <-ctx.Done():
				return
			}
		}
	}
}

// collect drains ch, failing if it doesn't close in time.
func collectCtxs(t *testing.T, ch <-chan *Context) []*Context {
	t.Helper()
	var out []*Context
	timeout := time.After(5 * time.Second)
	for {
		select {
		case c, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, c)
		case <-timeout:
			t.Fatal("timed out waiting for channel to close")
		}
	}
}

func TestScanPopulatesContext(t *testing.T) {
	eng := &fakeEngine{"a"}
	ss := Scanners{{Filename: "/var/log/a", engine: eng, tail: fakeTail("one", "two"), dryRun: true}}

	start := time.Now()
	got := collectCtxs(t, ss.Scan(context.Background()))
	if len(got) != 2 {
		t.Fatalf("got %d contexts, want 2", len(got))
	}
	for i, want := range []string{"one", "two"} {
		c := got[i]
		if c.Line != want {
			t.Errorf("line %d = %q, want %q", i, c.Line, want)
		}
		if c.Filename != "/var/log/a" {
			t.Errorf("Filename = %q", c.Filename)
		}
		if !c.DryRun {
			t.Error("DryRun not set")
		}
		if c.Engine != Handler(eng) {
			t.Error("Engine not set to the scanner's engine")
		}
		if c.Started.Before(start) || c.Started.After(time.Now()) {
			t.Errorf("Started %v out of range", c.Started)
		}
		if !c.OK() {
			t.Error("new context should be OK")
		}
	}
}

func TestScanNotDryRun(t *testing.T) {
	ss := Scanners{{Filename: "a", tail: fakeTail("x")}}
	got := collectCtxs(t, ss.Scan(context.Background()))
	if len(got) != 1 || got[0].DryRun {
		t.Fatalf("unexpected result %+v", got)
	}
}

func TestScanNoScanners(t *testing.T) {
	var ss Scanners
	if got := collectCtxs(t, ss.Scan(context.Background())); len(got) != 0 {
		t.Fatalf("got %d contexts, want 0", len(got))
	}
}

func TestScanMultipleScanners(t *testing.T) {
	ea, eb := &fakeEngine{"a"}, &fakeEngine{"b"}
	ss := Scanners{
		{Filename: "a", engine: ea, tail: fakeTail("a1", "a2")},
		{Filename: "b", engine: eb, tail: fakeTail("b1")},
	}
	got := collectCtxs(t, ss.Scan(context.Background()))
	var seen []string
	for _, c := range got {
		seen = append(seen, c.Filename+":"+c.Line)
		wantEng := Handler(ea)
		if c.Filename == "b" {
			wantEng = eb
		}
		if c.Engine != wantEng {
			t.Errorf("%s: wrong engine", c.Filename)
		}
	}
	sort.Strings(seen)
	want := []string{"a:a1", "a:a2", "b:b1"}
	if len(seen) != len(want) {
		t.Fatalf("got %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("got %v, want %v", seen, want)
		}
	}
}

func TestScanContextCancel(t *testing.T) {
	// a source that never finishes on its own
	blocking := func(ctx context.Context, ch chan string) { <-ctx.Done() }
	ss := Scanners{{Filename: "a", tail: blocking}}

	ctx, cancel := context.WithCancel(context.Background())
	ch := ss.Scan(ctx)

	select {
	case <-ch:
		t.Fatal("channel closed or produced before cancel")
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	if got := collectCtxs(t, ch); len(got) != 0 {
		t.Fatalf("got %d contexts after cancel, want 0", len(got))
	}
}

func TestFromFile(t *testing.T) {
	fn := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(fn, []byte("first\nsecond\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng := &fakeEngine{}
	ss := FromFile(fn, true, eng)
	if len(ss) != 1 || ss[0].Filename != fn {
		t.Fatalf("unexpected scanners %+v", ss)
	}

	got := collectCtxs(t, ss.Scan(context.Background()))
	if len(got) != 2 || got[0].Line != "first" || got[1].Line != "second" {
		t.Fatalf("unexpected contexts %+v", got)
	}
	if !got[0].DryRun || got[0].Engine != Handler(eng) || got[0].Filename != fn {
		t.Errorf("context fields not populated: %+v", got[0])
	}
}

func TestFromFileMissing(t *testing.T) {
	ss := FromFile(filepath.Join(t.TempDir(), "nope.log"), false, &fakeEngine{})
	if got := collectCtxs(t, ss.Scan(context.Background())); len(got) != 0 {
		t.Fatalf("got %d contexts from a missing file, want 0", len(got))
	}
}

func TestBuildScannersSkipsUnopenable(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.log")
	if err := os.WriteFile(good, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.log")

	var asked []string
	ss := BuildScanners([]string{missing, good}, true, func(src string) Handler {
		asked = append(asked, src)
		return &fakeEngine{src}
	})
	if len(ss) != 1 {
		t.Fatalf("got %d scanners, want 1", len(ss))
	}
	s := ss[0]
	if s.Filename != good || !s.dryRun || s.tail == nil {
		t.Errorf("unexpected scanner %+v", s)
	}
	if e, ok := s.engine.(*fakeEngine); !ok || e.name != good {
		t.Errorf("engine not built for %s", good)
	}
	if len(asked) != 1 || asked[0] != good {
		t.Errorf("engineFor called for %v, want only %s", asked, good)
	}
}

func TestBuildScannersEmpty(t *testing.T) {
	ss := BuildScanners(nil, false, func(string) Handler { return nil })
	if len(ss) != 0 {
		t.Fatalf("got %d scanners, want 0", len(ss))
	}
}

func TestBuildScannersEmptySourceSkipped(t *testing.T) {
	got := BuildScanners([]string{""}, false, func(string) Handler { return nil })
	if len(got) != 0 {
		t.Fatalf("expected empty source to be skipped, got %d scanners", len(got))
	}
}
