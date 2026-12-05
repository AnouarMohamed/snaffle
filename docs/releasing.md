# Releases

Releases use semantic version tags such as `v1.0.0`.

Before tagging:

```bash
make fmt-check
make vet
make race
make fuzz-smoke
go test -cover ./...
```

Update `README.md`, `docs/protocol.md`, and `docs/limitations.md` when behavior changes. A wire-protocol change must increment the protocol version according to `docs/protocol.md`; the application release version is separate.

Create and push an annotated tag:

```bash
git tag -a v1.0.0 -m 'Snaffle v1.0.0'
git push origin v1.0.0
```

The release workflow builds Linux amd64 binaries with `-trimpath`, `-buildvcs=false`, and version metadata, then publishes archives and SHA-256 checksums. It also pushes Linux amd64 container images to `ghcr.io/anouarmohamed/snaffle`, `ghcr.io/anouarmohamed/snaffle-selftest`, and `ghcr.io/anouarmohamed/snaffle-crackxor` using the release tag and `latest`. Binaries dynamically link libpcap; target machines need a compatible runtime library. Container images include that runtime library.

Local release-style builds:

```bash
make clean
make build VERSION=v1.0.0
./bin/snaffle version
```

Given identical Go, libpcap, toolchain, source, and build flags, builds are intended to be reproducible. Different operating systems, architectures, Go releases, or libpcap versions can produce different binaries and should be recorded as separate build environments.
