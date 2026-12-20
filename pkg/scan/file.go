package scan

import (
	"context"
	"log"
	"os"
)

func FromFile(filename string, dryRun bool, engine Handler) Scanners {
	return Scanners{
		&Scanner{
			Filename: filename,
			engine:   engine,
			tail:     scanFile(filename),
			dryRun:   dryRun,
		},
	}
}

func scanFile(filename string) func(ctx context.Context, ch chan string) {
	return func(ctx context.Context, ch chan string) {
		f, err := os.Open(filename)
		if err != nil {
			log.Printf("failed to open %s: %s", filename, err)
			close(ch)
			return
		}
		defer f.Close()
		if readLines(ctx, filename, f, ch) {
			close(ch)
		}
	}
}
