package scan

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"strings"
)

// MaxLineLength is the longest log line scanban will keep, in bytes. Anything
// past it is discarded (up to the next newline) so one huge line can neither
// stop a scan nor make a tailer buffer without limit. The start of the line,
// where the IP usually is, is still passed on to the rules.
const MaxLineLength = 1024 * 1024

// readLine reads up to the next newline from r and returns the line without
// its line ending. A line longer than MaxLineLength is cut to that length and
// truncated is true; the rest of it is read and thrown away. At the end of the
// input err is io.EOF and line holds whatever came before it, possibly "".
func readLine(r *bufio.Reader) (line string, truncated bool, err error) {
	var buf []byte
	for {
		chunk, rerr := r.ReadSlice('\n')
		if rerr == nil {
			chunk = chunk[:len(chunk)-1] // drop the newline
		}
		if room := MaxLineLength - len(buf); len(chunk) > room {
			buf = append(buf, chunk[:room]...)
			truncated = true
		} else {
			buf = append(buf, chunk...)
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		return strings.TrimSuffix(string(buf), "\r"), truncated, rerr
	}
}

// readLines sends every line of r to ch until r is exhausted or ctx is done.
// It returns false if ctx was cancelled. Overlong lines are truncated and
// logged; read errors are logged and end the scan.
func readLines(ctx context.Context, name string, r io.Reader, ch chan string) bool {
	br := bufio.NewReader(r)
	for {
		line, truncated, err := readLine(br)
		if truncated {
			log.Printf("%s: line longer than %d bytes, truncated", name, MaxLineLength)
		}
		if line != "" || err == nil {
			select {
			case <-ctx.Done():
				return false
			case ch <- line:
			}
		}
		if err == io.EOF {
			return true
		}
		if err != nil {
			log.Printf("error reading %s: %s", name, err)
			return true
		}
	}
}
