# Limitations

Snaffle is an authorized penetration-testing and security-research tool. These capability boundaries are intentional and should be considered when interpreting output or planning an engagement.

## Detection

- Inspection is heuristic, not a complete intrusion-detection system.
- Credential-like keyword matches are labeled heuristic. They are not proof that a valid credential was observed. Cookie and authorization-header events are replay candidates, not proof of valid account access.
- HTTP recognition covers common request forms, not every HTTP/1.1 edge case. HTTP/2 and HTTP/3 are not decoded.
- TLS inspection extracts SNI and session/legacy session IDs from unencrypted, reassembled ClientHello and ServerHello messages. Session IDs are identifiers, not encryption keys; displaying them does not enable TLS decryption. Encrypted ClientHello can hide SNI, and later encrypted handshake messages are not decoded.
- DNS inspection decodes standard UDP and TCP DNS messages supported by gopacket. DNS over TLS, HTTPS, and QUIC are not decoded.
- Capture files contain frames, not a statement that every network packet was observed. Packet drops, snaplen truncation, filters, virtual networking, and switch behavior can create gaps.

## TCP and IP

- Reassembly is bounded by flow count, memory, buffering, and idle timeouts. Data outside those limits is dropped or incomplete rather than allowed to consume unlimited memory.
- Reassembly handles ordinary sequence numbers, retransmissions, overlaps, and out-of-order segments, but it is not a complete host TCP-stack emulator.
- Ambiguous overlapping segments are handled deterministically; they may not match a particular endpoint's TCP policy.
- IP fragmentation is not reassembled.
- Connections already in progress and unusual handshakeless flows may lack enough state for complete reconstruction.
- Protocol parsers require their supported message to begin at an application-stream boundary they recognize.

## Transport and protocol

- Plain TCP and XOR do not authenticate peers or protect content. XOR is payload obfuscation for protocol exercises, not encryption.
- TLS is optional for compatibility with local exercises. Enable a trusted CA for meaningful server authentication; optionally require client certificates for mutual authentication.
- `-tls-insecure` disables certificate verification and should be confined to disposable lab setups.
- Protocol limits bound individual messages, connections, flow state, and per-session PCAP files. They do not impose a global disk quota or operating-system resource quota.

## ARP

- ARP supports IPv4 on Ethernet interfaces where both targets share the local subnet. It does not support IPv6 neighbor discovery or routed targets.
- Targets must answer ARP resolution before poisoning begins.
- Restoration is attempted after cancellation and poisoning errors, but application of the replies is not independently verified.
- `kill -9`, a kernel crash, or power loss prevents userspace restoration. Manual neighbor-table cleanup may be required.
- IP forwarding is deliberately not changed automatically. The operator must enable and later restore it for a forwarding MITM exercise.

## Cryptographic helper

- `crackxor` is not a general cryptanalysis or password-recovery system.
- Single-byte scoring and repeating-key frequency analysis produce ranked guesses, not guaranteed plaintext.
- AES modes require the correct known key, IV where applicable, and valid PKCS#7 padding. Authenticated encryption is not implied.

See `docs/testing.md` for the distinction between automated tests and live lab validation.
