# Makefile for bootc-qcow2-builder

PREFIX ?= /usr/local
VERSION := 0.3.0-dev

.PHONY: all build install test clean help

all: build

build:
	go build -o bootc-qcow2-builder ./cmd/bootc-qcow2-builder

install: build
	install -m 0755 bootc-qcow2-builder $(DESTDIR)$(PREFIX)/bin/bootc-qcow2-builder

test:
	go test ./...

clean:
	rm -f bootc-qcow2-builder
	go clean

help:
	@echo "bootc-qcow2-builder Makefile targets:"
	@echo "  all      - Build the Go tool (default)"
	@echo "  build    - Build the binary"
	@echo "  install  - Build and install the binary"
	@echo "  test     - Run the full Go test suite"
	@echo "  clean    - Remove build artifacts"
	@echo "  help     - Show this help"
