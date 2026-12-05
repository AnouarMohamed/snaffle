# Validation and evidence

Snaffle's repository evidence separates **recorded automated validation** from **live engagement validation**. The screenshots below are rendered from actual command output, not invented terminal text. Raw transcripts are included alongside them.

## Collector, HTTP, and session-candidate detection

![Collector self-test and PCAP verification](images/collector-selftest.png)

This recorded run demonstrates:

1. A collector accepting the versioned protocol.
2. A synthetic HTTP frame delivered by `selftest`.
3. A dedicated `session` event for an HTTP cookie.
4. HTTP request/body and credential-like keyword events.
5. A clean protocol close.
6. The generated PCAP being read by `tcpdump`, including the same cookie and form body.

Artifacts:

- [Raw terminal transcript](evidence/collector-selftest.txt)
- [SVG rendering](images/collector-selftest.svg)

### Reproduce

```bash
make build
./bin/snaffle collect -l 127.0.0.1:4444 -o loot/validation
```

In another terminal:

```bash
./bin/selftest -a 127.0.0.1:4444
PCAP=$(find loot/validation -name '*.pcap' -print -quit)
tcpdump -nn -A -r "$PCAP" 'tcp port 80'
```

The synthetic frame uses only reserved documentation addresses and fake lab values.

## TLS ClientHello and ServerHello session IDs

![TLS metadata and race-test validation](images/tls-session-tests.png)

The named tests construct session-bearing hello messages and exercise extraction through fragmented TCP/TLS records. The complete suite also runs with Go's race detector.

Artifacts:

- [Raw test transcript](evidence/tls-session-tests.txt)
- [SVG rendering](images/tls-session-tests.svg)

### Reproduce

```bash
go test -run 'TestClientHelloSessionIDAndSNI|TestFragmentedServerHelloSessionID' -v ./internal/inspect
go test -race ./...
```

## Continuous integration

Every pushed commit runs formatting checks, `go vet`, race-enabled tests, builds, and protocol/inspector fuzz smoke tests through [GitHub Actions](https://github.com/AnouarMohamed/snaffle/actions/workflows/test.yml). Release workflows build and package versioned artifacts.

## Live ARP and interception evidence

Automated self-tests do not prove that a particular Wi-Fi network, virtual adapter, gateway, or browser configuration permits interception. Record those results in the isolated VM lab rather than treating synthetic evidence as a substitute.

Recommended live evidence for an engagement report:

1. **Before interception:** victim/server connectivity and initial `ip neigh` output.
2. **ARP positioning:** resolved MAC addresses and active poisoning output from `snaffle arp`.
3. **Forwarded connectivity:** the victim application continuing to operate while `snaffle sniff` runs.
4. **Collector evidence:** protocol/session events and the generated PCAP filename.
5. **PCAP verification:** the same frames visible in Wireshark or `tcpdump`.
6. **Restoration:** Snaffle's restoration-attempt output and post-test neighbor-table verification.

Capture terminal output without altering it:

```bash
script --flush -c 'sudo ./bin/snaffle arp -i eth0 -t 192.168.56.20 -g 192.168.56.30' arp-session.txt
```

Use the desktop's screenshot tool for the corresponding terminal window. Store engagement screenshots separately from PCAPs and sanitize account data before publishing them.

## Regenerate the included screenshots

The renderer uses only Python's standard library. ImageMagick converts the resulting SVGs to PNG:

```bash
python3 scripts/render-terminal.py \
  docs/evidence/collector-selftest.txt \
  docs/images/collector-selftest.svg \
  --title 'Snaffle collector — recorded self-test and PCAP verification'

python3 scripts/render-terminal.py \
  docs/evidence/tls-session-tests.txt \
  docs/images/tls-session-tests.svg \
  --title 'TLS session metadata — regression tests and race suite'

convert -background none docs/images/collector-selftest.svg docs/images/collector-selftest.png
convert -background none docs/images/tls-session-tests.svg docs/images/tls-session-tests.png
```

For guided interception and application-session replay exercises, see [Session interception labs](SESSION_HIJACKING_LAB.md).
