package scan

import (
	"context"
	"os"
)

func FromStdin(dryRun bool, engine Handler) Scanners {
	return Scanners{
		&Scanner{
			Filename: "stdin",
			engine:   engine,
			tail:     scanStdin,
			dryRun:   dryRun,
		},
	}
}

func scanStdin(ctx context.Context, ch chan string) {
	if readLines(ctx, "stdin", os.Stdin, ch) {
		close(ch)
	}
}
