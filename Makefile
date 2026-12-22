# Makefile for naedoko

PREFIX ?= /usr/local
VERSION := 0.1.0-dev

.PHONY: all build install test clean help

all: build

build:
	go build -o naedoko ./cmd/naedoko

install: build
	install -m 0755 naedoko $(DESTDIR)$(PREFIX)/bin/naedoko

test:
	go test ./...

clean:
	rm -f naedoko
	go clean

help:
	@echo "naedoko Makefile targets:"
	@echo "  all      - Build the Go tool (default)"
	@echo "  build    - Build the binary"
	@echo "  install  - Build and install the binary"
	@echo "  test     - Run the full Go test suite"
	@echo "  clean    - Remove build artifacts"
	@echo "  help     - Show this help"
