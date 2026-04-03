# Build settings
BINARY_NAME=netdoctor
VERSION?=0.1.0
BUILD_TIME=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS=-ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}"

.PHONY: all build test lint clean help

all: lint test build

build:
	go build ${LDFLAGS} -o ${BINARY_NAME} ./cmd/netdoctor

test:
	go test -v -cover ./...

lint:
	golangci-lint run

clean:
	rm -f ${BINARY_NAME}

help:
	@echo "Available targets:"
	@echo "  build   - Build the binary with version metadata"
	@echo "  test    - Run all unit tests"
	@echo "  lint    - Run golangci-lint"
	@echo "  clean   - Remove binary"
