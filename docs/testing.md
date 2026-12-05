# Testing

## Prerequisites

Install Go and libpcap development headers. On Fedora:

```bash
sudo dnf install -y golang libpcap-devel
```

On Debian/Ubuntu:

```bash
sudo apt-get install -y golang libpcap-dev
```

## Unit and integration tests

```bash
go test ./...
go test -race ./...
go vet ./...
go test -cover ./...
```

The tests do not require root or live ARP poisoning. They use synthetic frames, in-memory streams, local TCP/TLS listeners, temporary directories, and fake packet writers.

## Fuzzing

Fuzz arbitrary input into decoders and parsers:

```bash
go test ./internal/protocol -fuzz=FuzzReadMessage -fuzztime=60s
go test ./internal/inspect -fuzz=FuzzInspect -fuzztime=60s
```

Available fuzz target names can be listed with:

```bash
go test ./internal/protocol -list=Fuzz
go test ./internal/inspect -list=Fuzz
```

Fuzzing writes cache entries outside the repository. A crash-producing input should be retained as a regression test.

## Benchmarks

Measure core codec and inspection allocations and throughput:

```bash
go test ./internal/protocol -run=^$ -bench=. -benchmem
go test ./internal/inspect -run=^$ -bench=. -benchmem
```

Benchmarks are regression indicators, not promises of network-wide performance. Compare results using the same Go version and hardware, and profile before optimizing.

## No-root end-to-end check

Build and run the collector in one terminal:

```bash
go build -o snaffle ./cmd/snaffle
go build -o selftest ./cmd/selftest
./snaffle collect -l 127.0.0.1:4444 -o loot/selftest
```

Send a synthetic HTTP frame in another terminal:

```bash
./selftest -a 127.0.0.1:4444
```

Verify the generated PCAP:

```bash
tcpdump -nn -A -r loot/selftest/*.pcap
```

## Live lab verification

Use `LAB_GUIDE.md` for the isolated three-VM topology. Live tests separately verify capabilities that unit tests intentionally do not invoke:

1. libpcap capture permissions and the selected interface.
2. Correct BPF exclusion of collector traffic.
3. Reassembly using traffic forced across multiple TCP segments.
4. ARP resolution, forwarding, poisoning, and neighbor-table restoration.
5. TLS authentication using the lab CA and, optionally, client certificates.

After ARP testing, check both hosts with `ip neigh`; successful transmission of restoration replies is not proof that a host applied them.

## Reproducible local build

```bash
mkdir -p bin
go build -trimpath -ldflags='-s -w' -o bin/snaffle ./cmd/snaffle
go build -trimpath -ldflags='-s -w' -o bin/selftest ./cmd/selftest
go build -trimpath -ldflags='-s -w' -o bin/crackxor ./cmd/crackxor
```

Go and libpcap versions still affect binary output. Release documentation should record both.
