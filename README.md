# snaffle

A small Go project for learning packet capture, ARP-based man-in-the-middle forwarding, pcap collection, and offline stream decoding in a network lab you own.

**Use only on your own VMs/networks or with explicit authorization.** The `arp` command changes other hosts' neighbor tables, and capture can expose sensitive traffic. There is no stealth, persistence, privilege escalation, or evasion functionality.

## Components

- `snaffle sniff`: capture raw frames with libpcap; save a pcap and/or stream frames to a collector.
- `snaffle collect`: receive frames, write standard pcaps, and print HTTP/DNS/TLS/credential-like quick hits.
- `snaffle arp`: poison two lab hosts' ARP caches and restore them on Ctrl-C.
- `crackxor`: practice single-byte XOR, repeating-key XOR, and known-key AES decoding.
- `selftest`: verify the collector protocol without root or live capture.

## Fedora quick start

```bash
sudo dnf install -y golang git libpcap libpcap-devel tcpdump wireshark-cli
git clone https://github.com/AnouarMohamed/snaffle.git
cd snaffle
go build -o snaffle .
go build -o crackxor ./tools/crackxor
go build -o selftest ./tools/selftest
```

Run the no-root collector test in two terminals:

```bash
# Terminal 1
./snaffle collect -l 127.0.0.1:4444 -o loot

# Terminal 2
./selftest -a 127.0.0.1:4444
```

The collector should print an HTTP request and a test password hit, then create a pcap under `loot/`.

## Full lab instructions

**Read [LAB_GUIDE.md](LAB_GUIDE.md).** It contains:

- Exact Fedora installation and NetworkManager commands.
- An isolated three-VM topology with static addresses.
- A real victim-to-attacker capture/exfiltration exercise.
- A real ARP MITM exercise with forwarding and restoration.
- Expected output and pcap analysis commands.
- TLS key-log, XOR, and AES decoding examples.
- Detection, troubleshooting, firewall cleanup, and ARP recovery.

## Build

```bash
go mod download
go build -o snaffle .
go build -o crackxor ./tools/crackxor
go build -o selftest ./tools/selftest
go vet ./...
```

The project uses [`github.com/gopacket/gopacket`](https://github.com/gopacket/gopacket) and libpcap. Live capture and ARP sending require root or suitable capabilities. The collector and self-test do not.

## Safety notes

- Keep the collector on `127.0.0.1` unless you intentionally need a remote lab implant.
- The exfiltration protocol has no authentication or transport security.
- Optional `-k` XOR obfuscation is not encryption; JSON protocol headers remain plaintext.
- Stop `arp` with **Ctrl-C**, not `kill -9`, so it can restore neighbor tables.
- Enable IP forwarding only for the MITM exercise and restore its previous value afterward.
- Do not commit pcaps: lab traffic can still contain data you did not intend to capture.

## License

MIT. See [LICENSE](LICENSE).
