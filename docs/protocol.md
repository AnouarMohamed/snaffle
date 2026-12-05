# Snaffle collector wire protocol, version 1

This document specifies version 1 of the stream protocol implemented by
`snaffle/internal/protocol`. It is intended to be sufficient for an independent
implementation.

## Transport and byte order

The protocol runs over an ordered byte stream, normally TCP or TLS over TCP.
Multi-byte integers are unsigned and big-endian. Each side can send messages;
this specification does not assign a request/response role to either side.
Version 1 has no negotiation or extension mechanism. A peer that does not
support version 1 must not silently reinterpret the message as another version.

## Framing

Every message has this exact layout:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | `total_length`, including these four bytes and everything after them |
| 4 | 2 | `header_length`, the JSON header size in bytes |
| 6 | `header_length` | One UTF-8 JSON object |
| `6 + header_length` | `total_length - 6 - header_length` | Binary payload |

Equivalently:

```text
[4-byte BE total_length][2-byte BE header_length][JSON header][payload]
```

`total_length` is not just the body length. It includes the complete message.
The following limits apply to every implementation:

| Quantity | Limit |
|---|---:|
| Minimum `total_length` | 6 |
| Maximum `total_length` (`MaxMessageSize`) | 8,388,608 bytes (8 MiB) |
| Maximum JSON header (`MaxHeaderSize`) | 65,535 bytes |
| Absolute maximum payload (`MaxPayloadSize`) | 8,388,602 bytes |
| Maximum representable sequence | 18,446,744,073,709,551,615 (`uint64`) |

The header length must be nonzero, must fit in two bytes, and must not exceed
`total_length - 6`. A payload can also be empty. Because a valid header is
necessarily nonempty, the total-length rule normally gives a payload a lower
effective maximum than the absolute `MaxPayloadSize` constant.

A receiver must validate `total_length` and `header_length` **before allocating
space for the corresponding body**. In particular, a huge four-byte length is
an immediate size error, not an instruction to reserve that much memory.

No padding, alignment, checksum, or trailing bytes belong to a message. Bytes
following the declared end belong to the next message on the stream.

## JSON header rules

The common fields are:

```json
{
  "version": 1,
  "type": "FRAME",
  "sequence": 42
}
```

- `version` is required and must be the JSON integer `1`.
- `type` is required and is one of the exact uppercase strings `HELLO`,
  `FRAME`, `HEARTBEAT`, `ERROR`, or `CLOSE`.
- `sequence` is required, must be an unsigned integer in the range 1 through
  `2^64-1`, and is encoded as a JSON number, not a string. Zero, negatives,
  fractions, exponents that do not decode exactly to the implementation's
  integer type, nulls, and overflows are invalid. Senders should allocate
  monotonically increasing values per sending direction. The Go `Codec`
  validates each value but deliberately does not track gaps, duplicates, or
  cross-message ordering; an application needing those session semantics must
  add them.
- Exactly one of the optional common representation's typed fields (`hello`,
  `frame`, or `error`) is present when required by the type below. In the other
  types, none of those fields is present, even with a null value.
- The binary payload is never represented in the JSON header.

JSON decoding is strict:

1. The header consists of exactly one JSON object, optionally surrounded by
   JSON whitespace. A second JSON value, trailing garbage, an array, a scalar,
   or a null header is invalid.
2. Field names are case-sensitive. Unknown fields at any level are invalid.
3. Duplicate object fields are invalid; implementations must not silently use
   the first or last duplicate.
4. Required fields must be present and non-null. Numeric fields must have the
   specified integer range; floating-point spellings such as `1.0` are not
   accepted by the Go implementation for integer fields.
5. Unknown message types and unsupported versions are errors.

Field order and insignificant whitespace do not affect interoperability.
Implementations must not rely on Go's emitted field order.

## Message types

### HELLO

`hello` is required and has this form:

```json
{
  "version": 1,
  "type": "HELLO",
  "sequence": 1,
  "hello": {
    "host": "collector-vm",
    "iface": "eth0",
    "link_type": 1
  }
}
```

- `host` and `iface` are required, non-empty strings.
- `link_type` is required and is an unsigned 32-bit integer. Zero is valid;
  values above 4,294,967,295 are invalid. It identifies the link-layer format
  of captured frames (commonly a libpcap/DLT value).
- The payload must be empty.
- `frame` and `error` must be absent.

The protocol does not require HELLO to be the first message. Session policy,
such as requiring one initial HELLO, belongs to the collector application.

### FRAME

`frame` is required:

```json
{
  "version": 1,
  "type": "FRAME",
  "sequence": 2,
  "frame": {
    "unix_nano": 1700000000123456789,
    "orig_len": 1514
  }
}
```

The payload contains the captured bytes, after reversing payload obfuscation
when configured.

- `unix_nano` is required and is a signed 64-bit integer containing the capture
  timestamp in Unix nanoseconds. All signed 64-bit values are representable;
  zero and negative timestamps are not rejected by the codec.
- `orig_len` is required, nonnegative, and is the frame's original wire length
  in bytes. It must be greater than or equal to the actual payload length. It
  can be greater when capture used a snapshot length and truncated the frame.
- A zero-length captured frame is valid if `orig_len` is zero.
- `hello` and `error` must be absent.

### HEARTBEAT

Only the three common fields are present. The payload must be empty, and
`hello`, `frame`, and `error` must be absent.

```json
{"version":1,"type":"HEARTBEAT","sequence":3}
```

### ERROR

`error` is required:

```json
{
  "version": 1,
  "type": "ERROR",
  "sequence": 4,
  "error": {
    "code": "CAPTURE_FAILED",
    "message": "capture device disappeared"
  }
}
```

`code` and `message` are required, non-empty strings. `code` is intended for
machine handling; `message` is human-readable. No code registry is imposed by
version 1. The payload must be empty, and `hello` and `frame` must be absent.
Receiving ERROR does not automatically close the underlying stream.

### CLOSE

Only the common fields are present. The payload must be empty, and all typed
metadata fields must be absent. There is no version-1 close-reason field; use a
separate ERROR before CLOSE if one is needed.

```json
{"version":1,"type":"CLOSE","sequence":5}
```

Reading or writing CLOSE does not itself close the network connection. The
application owns connection shutdown.

## Payload obfuscation and TLS

A `Codec` can be configured with an explicit repeating XOR key. An absent or
empty key disables transformation. For each message independently, payload
byte `i` is transformed as:

```text
cipher[i] = plain[i] XOR key[i mod len(key)]
```

Decoding applies the same operation. The key restarts at index zero for every
message. The prefix and JSON header are always plaintext, and lengths describe
the transformed bytes (XOR does not change their length). Writers transform a
copy and must not mutate the caller's payload. The key belongs to the `Codec`
instance; there is no package-global key.

**Repeating XOR is obfuscation, not encryption.** It supplies no meaningful
confidentiality, integrity, peer authentication, or protection against replay.
Known or guessable packet contents can reveal key material. Do not describe a
connection using XOR alone as secure.

For security, run the protocol over a correctly configured and authenticated
TLS transport, for example by passing a `*tls.Conn` as the codec's reader and
writer. TLS then protects the complete prefix, JSON header, and payload. XOR,
if also enabled, is simply an independent inner transformation and is not a
substitute for TLS. The peers must agree on its use out of band; version 1 does
not signal an XOR key or algorithm in the header.

## Incomplete reads, writes, and recovery

Readers must continue across ordinary short reads until the requested field is
full or an error occurs. At a message boundary, EOF before any prefix byte is a
clean `io.EOF`. EOF after any byte of the prefix, header, or payload has been
consumed is an incomplete message (`io.ErrUnexpectedEOF` in Go). A reader that
returns `(0, nil)` without making progress fails with `io.ErrNoProgress` rather
than spinning forever.

Writers must retry partial writes until the complete part is written. A writer
returning `(0, nil)` fails with `io.ErrShortWrite`. Invalid read/write counts
and underlying I/O errors are returned, preserving the underlying error for
`errors.Is`.

After truncation, a malformed length/header, or a write partway through a
message, message boundaries are not trustworthy. Close or reset the stream;
the Go decoder does not scan for a candidate next prefix or drain an invalid
message to resynchronize. This also matters when a semantic header error is
found before its declared payload has been read.

## Go API

```go
codec := protocol.New(reader, writer, xorKey) // key may be nil

err := codec.WriteMessage(&protocol.Message{
    Version:  protocol.Version,
    Type:     protocol.TypeFrame,
    Sequence: 1,
    Frame:    &protocol.Frame{UnixNano: timestamp, OrigLen: originalLength},
    Payload:  capturedBytes,
})

msg, err := codec.ReadMessage()
```

`New` copies the XOR key. Either stream endpoint can be nil for one-way use.
`Codec` is not safe for concurrent use in the same direction. Message size
constants and the five `Type...` constants are exported. Returned errors can be
inspected with `errors.Is` using `ErrInvalidMessage`, `ErrInvalidLength`,
`ErrLimitExceeded`, `ErrUnsupportedVersion`, `ErrUnknownType`, and standard I/O
sentinels. `errors.As` can retrieve `*protocol.ProtocolError`, whose `Op` and
`Field` identify the failed operation and field.
