package scan

import (
	"context"
	"sync"
	"time"
)

// BuildScanners creates one scanner per log source. Sources that can't be
// opened are logged and skipped.
func BuildScanners(sources []string, dryRun bool, engineFor func(source string) Handler) Scanners {
	s := &Scanners{}
	for _, src := range sources {
		t, err := NewTailerFromFileConfig(src)
		if err != nil {
			continue
		}
		*s = append(*s, &Scanner{
			Filename: src,
			engine:   engineFor(src),
			tail:     t.Tail,
			dryRun:   dryRun,
		})
	}
	return *s
}

type Scanner struct {
	Filename string
	engine   Handler // rule engine scoped to this file source
	tail     func(context.Context, chan string)
	dryRun   bool
}

type Scanners []*Scanner

func (s *Scanners) Scan(ctx context.Context) <-chan *Context {
	ch := make(chan *Context)
	wg := new(sync.WaitGroup)

	for _, s := range *s {
		wg.Add(1)
		go func(s *Scanner) {
			defer wg.Done()
			lines := make(chan string)
			go s.tail(ctx, lines)

			for {
				select {
				case <-ctx.Done():
					return
				case l, ok := <-lines:
					if !ok {
						return
					}
					ch <- &Context{
						Filename: s.Filename,
						Line:     l,
						DryRun:   s.dryRun,
						Started:  time.Now(),
						Engine:   s.engine,
					}
				}
			}
		}(s)
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	return ch
}
