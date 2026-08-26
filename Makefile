# Build settings
BINARY_NAME=netdoctor
VERSION?=$(shell ./scripts/version.sh)
BUILD_TIME=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS=-ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}"

.PHONY: all check build test race vet lint integration version clean help

all: check

check: test race vet build

build:
	go build ${LDFLAGS} -o ${BINARY_NAME} ./cmd/netdoctor

version:
	@./scripts/version.sh

test:
	go test -v -cover ./...

race:
	go test -race ./...

vet:
	go vet ./...

integration: build
	./scripts/integration-netns.sh

lint:
	golangci-lint run

clean:
	rm -f ${BINARY_NAME}

help:
	@echo "Available targets:"
	@echo "  check   - Run tests, race detector, vet, and build"
	@echo "  build   - Build the binary with version metadata"
	@echo "  test    - Run all unit tests"
	@echo "  race    - Run tests with the race detector"
	@echo "  vet     - Run go vet"
	@echo "  lint    - Run golangci-lint"
	@echo "  integration - Run isolated network-namespace measurement harness (root or unshare userns)"
	@echo "  version - Print Git-derived build version"
	@echo "  clean   - Remove binary"
