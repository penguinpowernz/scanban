
build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o usr/bin/scanban ./cmd/scanban
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o usr/bin/scanban-tui ./cmd/scanban-tui

.PHONY: pkg
pkg:
	ian pkg
