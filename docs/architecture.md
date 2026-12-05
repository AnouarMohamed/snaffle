# Architecture

Snaffle is split by responsibility. Command packages parse flags and assemble components; reusable logic lives under `internal/`.

## Components

| Package | Responsibility |
|---|---|
| `cmd/snaffle` | `sniff`, `collect`, `arp`, and `ifaces` command-line workflows |
| `cmd/selftest` | Synthetic collector client that requires no capture privileges |
| `cmd/crackxor` | CLI for the offline XOR/AES practice library |
| `internal/capture` | libpcap setup, interface selection, BPF filtering, and frame acquisition |
| `internal/protocol` | Versioned message encoding, decoding, validation, and optional payload XOR |
| `internal/collector` | Listener, connection limits, deadlines, session lifecycle, and graceful shutdown |
| `internal/inspect` | Bounded TCP reassembly and DNS, HTTP, TLS, and keyword inspection |
| `internal/arp` | Interface/subnet validation, target resolution, poisoning, and restoration |
| `internal/pcapfile` | Exclusive PCAP creation, length normalization, timestamps, and size limits |
| `internal/transport` | Standard TLS server/client configuration and optional mutual TLS |
| `internal/crackxor` | Testable XOR analysis and known-key AES decryption |

## Capture data flow

```text
libpcap
   |
   v
internal/capture ----> internal/pcapfile (optional local PCAP)
   |
   v
internal/protocol ----> TCP or TLS ----> internal/collector
                                              |
                              +---------------+---------------+
                              v                               v
                     internal/pcapfile                internal/inspect
                     one PCAP per session              bounded flow state
                                                              |
                                                              v
                                                        structured log events
```

A capture session starts with `HELLO`, followed by sequence-numbered `FRAME` and `HEARTBEAT` messages. `ERROR` reports a protocol failure and `CLOSE` ends a session. Message sizes are checked before allocation.

Each collector connection owns its PCAP writer and inspector. This avoids shared inspection state between clients. The server bounds concurrent connections and each PCAP's size; the inspector bounds flow count, per-flow/per-stream buffering, total per-session buffering (16 MiB by default), and idle lifetime.

## Shutdown and failure behavior

- Capture retries failed sessions until its retry delay or context cancellation.
- Capture writes a new local PCAP for every reconnect; existing files are never truncated.
- Collector shutdown closes the listener and active connections, then waits for handlers.
- Deadlines bound idle network operations.
- Invalid protocol messages terminate the offending session rather than corrupting later messages.
- ARP restoration runs after normal cancellation and after poisoning/transmission errors once poisoning has started.
- PCAP and socket write errors are returned to their owning session.

## Concurrency model

A collector uses one goroutine per accepted connection up to its configured limit. The protocol codec is safe for independent connections because XOR configuration is immutable and passed explicitly. Inspector instances are intentionally connection-local and are not concurrent-global state.

The ARP command uses one capture handle for requests, replies, poisoning, and restoration. Live capture uses bounded libpcap reads so heartbeats and cancellation are serviced even when no frames arrive.
