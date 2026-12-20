package scan

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func collect(t *testing.T, ch chan string) []string {
	t.Helper()
	var got []string
	timeout := time.After(5 * time.Second)
	for {
		select {
		case l, ok := <-ch:
			if !ok {
				return got
			}
			got = append(got, l)
		case <-timeout:
			t.Fatalf("timed out waiting for lines, got %d so far", len(got))
		}
	}
}

func overlongInput() (string, string) {
	long := "1.2.3.4 " + strings.Repeat("x", MaxLineLength*2)
	return "first 10.0.0.1\r\n" + long + "\nafter 10.0.0.2\n\nlast 10.0.0.3", long
}

func checkLines(t *testing.T, got []string, long string) {
	t.Helper()
	want := []string{"first 10.0.0.1", long[:MaxLineLength], "after 10.0.0.2", "", "last 10.0.0.3"}
	if len(got) != len(want) {
		t.Fatalf("got %d lines, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: got %.40q (len %d), want %.40q (len %d)", i, got[i], len(got[i]), want[i], len(want[i]))
		}
	}
}

func TestReadLine(t *testing.T) {
	in, long := overlongInput()
	r := bufio.NewReader(strings.NewReader(in))

	var got []string
	var truncs []bool
	for {
		line, tr, err := readLine(r)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		if line != "" || err == nil {
			got = append(got, line)
			truncs = append(truncs, tr)
		}
		if err == io.EOF {
			break
		}
	}
	checkLines(t, got, long)
	for i, tr := range truncs {
		if tr != (i == 1) {
			t.Errorf("line %d: truncated = %v", i, tr)
		}
	}
}

func TestReadLineExactlyMax(t *testing.T) {
	exact := strings.Repeat("y", MaxLineLength)
	r := bufio.NewReader(strings.NewReader(exact + "\nnext\n"))
	line, tr, err := readLine(r)
	if err != nil || tr || line != exact {
		t.Fatalf("got len %d truncated=%v err=%v", len(line), tr, err)
	}
	line, _, _ = readLine(r)
	if line != "next" {
		t.Fatalf("got %q, want next", line)
	}
}

func TestScanFileOverlongLine(t *testing.T) {
	in, long := overlongInput()
	fn := filepath.Join(t.TempDir(), "big.log")
	if err := os.WriteFile(fn, []byte(in), 0o644); err != nil {
		t.Fatal(err)
	}
	ch := make(chan string)
	go scanFile(fn)(context.Background(), ch)
	checkLines(t, collect(t, ch), long)
}

func TestScanStdinOverlongLine(t *testing.T) {
	in, long := overlongInput()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		io.WriteString(pw, in)
		pw.Close()
	}()
	old := os.Stdin
	os.Stdin = pr
	defer func() { os.Stdin = old }()

	ch := make(chan string)
	go scanStdin(context.Background(), ch)
	checkLines(t, collect(t, ch), long)
}

func TestTailerOverlongLine(t *testing.T) {
	in, long := overlongInput()
	fn := filepath.Join(t.TempDir(), "big.log")
	if err := os.WriteFile(fn, []byte(in+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tl, err := NewTailer(fn, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan string, 10)
	go tl.Tail(ctx, ch)

	// the tailer skips empty lines
	want := []string{"first 10.0.0.1", long[:MaxLineLength], "after 10.0.0.2", "last 10.0.0.3"}
	for i, w := range want {
		select {
		case got := <-ch:
			if got != w {
				t.Errorf("line %d: got %.40q (len %d), want %.40q", i, got, len(got), w)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for line %d", i)
		}
	}
}
