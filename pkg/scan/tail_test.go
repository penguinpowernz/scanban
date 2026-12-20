package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testRotateEvery = 20 * time.Millisecond

func appendTo(t *testing.T, fn, s string) {
	t.Helper()
	f, err := os.OpenFile(fn, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func expectLines(t *testing.T, ch chan string, want ...string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for _, w := range want {
		select {
		case got := <-ch:
			if got != w {
				t.Fatalf("got line %q, want %q", got, w)
			}
		case <-timeout:
			t.Fatalf("timed out waiting for line %q", w)
		}
	}
}

func startTailer(t *testing.T, fn string) chan string {
	t.Helper()
	tl, err := NewTailer(fn, false)
	if err != nil {
		t.Fatal(err)
	}
	tl.rotateEvery, tl.pollEvery = testRotateEvery, 5*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ch := make(chan string, 100)
	go func() { tl.Tail(ctx, ch); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ch
}

// copytruncate keeps the inode and empties the file in place, so the tailer
// must notice the file is shorter than its read position and start over.
func TestTailerCopytruncate(t *testing.T) {
	fn := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(fn, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ch := startTailer(t, fn)

	appendTo(t, fn, "old line one with plenty of padding\nold line two with plenty of padding\n")
	expectLines(t, ch, "old line one with plenty of padding", "old line two with plenty of padding")

	if err := os.Truncate(fn, 0); err != nil {
		t.Fatal(err)
	}
	// let a rotation check see the empty file before new lines arrive
	time.Sleep(10 * testRotateEvery)
	appendTo(t, fn, "new 1\nnew 2\n")
	expectLines(t, ch, "new 1", "new 2")

	// and again, to make sure tailing carries on after a rewind
	appendTo(t, fn, "new 3\n")
	expectLines(t, ch, "new 3")
}

// New lines written after the truncation but before the rotation check are
// still read, as long as the file stays shorter than the old read position.
func TestTailerCopytruncateWithLinesBeforeCheck(t *testing.T) {
	fn := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(fn, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ch := startTailer(t, fn)

	appendTo(t, fn, "a long old line that takes up lots of room in the file\n")
	expectLines(t, ch, "a long old line that takes up lots of room in the file")

	f, err := os.OpenFile(fn, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("short 1\nshort 2\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	expectLines(t, ch, "short 1", "short 2")
}

// The read position excludes bytes the reader has buffered but not handed out,
// and a rewind must throw that buffer away.
func TestTailerRewindIfTruncated(t *testing.T) {
	fn := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(fn, []byte("line one\nline two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tl, err := NewTailer(fn, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.f.Close()

	// reads the whole file into the buffer but consumes only the first line
	if line, _, err := readLine(tl.r); err != nil || line != "line one" {
		t.Fatalf("got %q, %v", line, err)
	}
	// the file is shorter than the OS offset (18) but not the read position (9)
	if err := os.Truncate(fn, 12); err != nil {
		t.Fatal(err)
	}
	if rewound, err := tl.rewindIfTruncated(); err != nil || rewound {
		t.Fatalf("rewound=%v err=%v, want no rewind", rewound, err)
	}

	if err := os.WriteFile(fn, []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rewound, err := tl.rewindIfTruncated(); err != nil || !rewound {
		t.Fatalf("rewound=%v err=%v, want rewind", rewound, err)
	}
	if line, _, err := readLine(tl.r); err != nil || line != "new" {
		t.Fatalf("after rewind got %q, %v; want \"new\"", line, err)
	}
}
