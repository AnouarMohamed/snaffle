BINARY_DIR ?= bin
VERSION ?= dev
GOFLAGS ?= -trimpath -buildvcs=false
SNAFFLE_LDFLAGS = -s -w -X main.version=$(VERSION)

.PHONY: all build test race vet fmt fmt-check fuzz-smoke clean

all: fmt-check vet test build

build:
	mkdir -p $(BINARY_DIR)
	go build $(GOFLAGS) -ldflags='$(SNAFFLE_LDFLAGS)' -o $(BINARY_DIR)/snaffle ./cmd/snaffle
	go build $(GOFLAGS) -ldflags='-s -w' -o $(BINARY_DIR)/selftest ./cmd/selftest
	go build $(GOFLAGS) -ldflags='-s -w' -o $(BINARY_DIR)/crackxor ./cmd/crackxor

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)

fuzz-smoke:
	go test ./internal/protocol -run=^$$ -fuzz=FuzzReadMessage -fuzztime=5s -parallel=1
	go test ./internal/inspect -run=^$$ -fuzz=FuzzInspect -fuzztime=5s -parallel=1

clean:
	rm -rf $(BINARY_DIR)
