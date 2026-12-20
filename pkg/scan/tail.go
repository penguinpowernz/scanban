package scan

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"syscall"
	"time"
)

// ScanAll makes tailers read files from the start instead of only new lines.
var ScanAll bool

type tailer interface {
	Tail(ctx context.Context, lines chan string)
}

func NewTailerFromFileConfig(path string) (tailer, error) {
	var t tailer
	var err error

	switch {
	case strings.HasPrefix(path, "docker://"):
		t, err = NewDockerTailer(path, !ScanAll)
		if err != nil {
			log.Printf("failed to open %s: %s", path, err)
			return nil, err
		}
	case path != "":
		t, err = NewTailer(path, !ScanAll)
		if err != nil {
			log.Printf("failed to open %s: %s", path, err)
			return nil, err
		}
	default:
		log.Printf("failed to open tail: no path or docker specified in config")
		return nil, errors.New("no path or docker specified in config")
	}

	return t, nil
}

// Tailer tails a file. It detects rotation either by the file's inode changing
// (the file was moved or deleted and recreated) or by the file shrinking below
// the read position (logrotate's copytruncate, where the inode stays the same)
type Tailer struct {
	fn  string
	ino uint64
	f   *os.File
	r   *bufio.Reader

	// how often to check for rotation, and how long to wait at EOF before
	// reading again; fields so tests can shorten them
	rotateEvery time.Duration
	pollEvery   time.Duration
}

// NewTailer returns a new tailer, with the option to specify if it should tail
// the entire file or only the new lines that are added to the file
func NewTailer(fn string, newLinesOnly bool) (*Tailer, error) {
	t := &Tailer{fn: fn, rotateEvery: 5 * time.Second, pollEvery: time.Second}
	return t, t.open(newLinesOnly)
}

func (t *Tailer) open(newLinesOnly bool) error {
	// Close any previously open file to avoid fd leak on rotation
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}

	f, err := os.Open(t.fn)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if newLinesOnly {
		f.Seek(0, io.SeekEnd)
	}
	t.f = f
	t.r = bufio.NewReader(f)
	t.ino = uint64(fi.Sys().(*syscall.Stat_t).Ino)
	return nil
}

func (t *Tailer) hasInodeChanged() bool {
	fi, err := os.Stat(t.fn)
	if err != nil {
		return false
	}
	return t.ino != uint64(fi.Sys().(*syscall.Stat_t).Ino)
}

// rewindIfTruncated seeks back to the start of the file if it is now smaller
// than the read position, as happens when it is rotated with copytruncate.
// The read position is the file offset less whatever the reader has buffered
// but not yet handed out. It reports whether it rewound.
func (t *Tailer) rewindIfTruncated() (bool, error) {
	fi, err := t.f.Stat()
	if err != nil {
		return false, err
	}
	off, err := t.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return false, err
	}
	if pos := off - int64(t.r.Buffered()); fi.Size() >= pos {
		return false, nil
	}
	if _, err := t.f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	t.r.Reset(t.f)
	return true, nil
}

// Tail reads new lines from the file and sends them to lines.
// It checks for log rotation every 5 seconds via a ticker rather than
// a tight spin, avoiding both the CPU-spin and the fd-leak on rotation.
func (t *Tailer) Tail(ctx context.Context, lines chan string) {
	defer func() {
		if t.f != nil {
			t.f.Close()
		}
	}()

	rotateTicker := time.NewTicker(t.rotateEvery)
	defer rotateTicker.Stop()

	for {
		// Drain all available lines before checking for rotation/ctx
		for {
			line, truncated, err := readLine(t.r)
			if truncated {
				log.Printf("%s: line longer than %d bytes, truncated", t.fn, MaxLineLength)
			}
			if line != "" {
				lines <- line
			}
			if err == io.EOF {
				break // no more data right now
			}
			if err != nil {
				log.Printf("error reading %s: %s", t.fn, err)
				return
			}
		}

		// Wait for new data, rotation, or shutdown
		select {
		case <-ctx.Done():
			return
		case <-rotateTicker.C:
			if t.hasInodeChanged() {
				if err := t.open(false); err != nil {
					log.Printf("failed to reopen %s: %s", t.fn, err)
					return
				}
			} else if rewound, err := t.rewindIfTruncated(); err != nil {
				log.Printf("error checking %s for truncation: %s", t.fn, err)
			} else if rewound {
				log.Printf("%s was truncated, reading from the start", t.fn)
			}
		case <-time.After(t.pollEvery):
			// brief sleep so we don't busy-poll on EOF
		}
	}
}
