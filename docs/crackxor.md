# crackxor

`crackxor` is an offline lab/CTF helper for single-byte XOR, repeating-key XOR,
and known-key AES decryption. Use it only on data you are authorized to analyze.
It does not capture traffic and it does not provide authenticated encryption.

## Build and test

From the repository root:

```sh
go build -o crackxor ./cmd/crackxor
go test ./internal/crackxor ./cmd/crackxor
```

The original `tools/crackxor` remains separate.

## Command-line interface

```text
crackxor -in FILE [-m single|repeat|aes] [options]
```

| Flag | Meaning |
| --- | --- |
| `-in FILE` | Required raw-byte input file. The file itself is not hex decoded. |
| `-m MODE` | `single` (default), `repeat`, or `aes`. |
| `-known TEXT` | Known plaintext aligned to the start of the input in repeat mode; default `flag{`. |
| `-klen N` | Repeating key length. Zero infers `len(known)`. A value greater than `len(known)` selects frequency-only recovery. |
| `-key HEX` | AES key: exactly 16, 24, or 32 bytes after hex decoding. |
| `-iv HEX` | AES-CBC IV: exactly 16 bytes after hex decoding. Empty selects AES-ECB. |
| `-out FILE` | Write plaintext to a file with mode `0600` instead of stdout. |

Recovered plaintext is raw binary on stdout; no newline is added. Candidate and
key diagnostics go to stderr. Errors also go to stderr and produce a non-zero
exit status. `-out` leaves stdout empty and reports the output file on stderr.

## Single-byte XOR

```sh
./crackxor -in captured.bin -m single
./crackxor -in captured.bin -m single -out best.bin
```

All 256 keys are tried. The five highest-scoring candidates are printed to
stderr and the highest-scoring plaintext is emitted. The score favors spaces,
letters, digits, and common whitespace, gives a smaller reward to other ASCII
printable bytes, and penalizes other bytes. Ties are resolved by ascending key.
This ranking is a heuristic: the first candidate is not guaranteed to be the
correct decryption, especially for short, compressed, encrypted, or non-English
input. Review the other candidates rather than treating the score as proof.

## Repeating-key XOR

### Known plaintext

If the plaintext starts with `flag{` and the repeating key has five bytes:

```sh
./crackxor -in captured.bin -m repeat -known 'flag{' -klen 5
```

With `-klen 0`, the key length is inferred from the known plaintext length. The
known plaintext is aligned with both the first ciphertext byte and the first key
byte. It must fit inside the ciphertext, and the key length must be positive and
no greater than the ciphertext length. If the known string is longer than the
requested key, only the prefix needed to recover the key is used.

### Frequency guesses

If `-klen` is greater than the known plaintext length, the known plaintext is
ignored and **every** key byte is guessed independently. Supplying an empty
`-known` with a positive `-klen` also selects this mode:

```sh
./crackxor -in captured.bin -m repeat -known '' -klen 16
```

For each key column, the guess assumes its most frequent ciphertext byte decodes
to ASCII space (`0x20`). Equal frequencies choose the lowest ciphertext byte.
The CLI explicitly prints `method = frequency-analysis` and a heuristic warning;
the library result exposes the same information.

These guesses are often wrong for short inputs, columns with few samples,
non-text data, text where space is not most common, or a mistaken key length.
The tool does not search for the key length, combine partial known plaintext
with frequency guesses, or verify that a guessed key is correct.

## Known-key AES

AES-ECB (empty `-iv`):

```sh
./crackxor -in captured.bin -m aes \
  -key 000102030405060708090a0b0c0d0e0f
```

AES-CBC:

```sh
./crackxor -in captured.bin -m aes \
  -key 2b7e151628aed2a6abf7158809cf4f3c \
  -iv 000102030405060708090a0b0c0d0e0f
```

Keys and IVs are hex strings, while input and output files contain raw bytes.
Ciphertext must be non-empty and a multiple of 16 bytes. PKCS#7 padding is
**mandatory**: after decryption, a zero padding length, a length greater than 16,
non-identical padding bytes, or any other malformed padding causes an error.
No plaintext is emitted in that case. This differs from permissive unpadding
routines that return the original bytes when padding looks invalid.

ECB and CBC do not authenticate ciphertext. A wrong key, wrong IV, or modified
ciphertext can occasionally produce syntactically valid padding, so successful
unpadding does not establish authenticity or correctness. CBC also requires the
correct original IV. ECB generally reveals repeated plaintext-block patterns
and should not be used for new designs.

## Library API

The CLI is a thin wrapper around `snaffle/internal/crackxor`; cryptographic
functions return errors and do not print, read files, or terminate the process.
The principal API is:

```go
func SingleByteXOR(data []byte, key byte) []byte
func ScorePlaintext(data []byte) float64
func RankSingleByteXOR(data []byte) ([]SingleByteCandidate, error)

func XORRepeatingKey(data, key []byte) ([]byte, error)
func RecoverRepeatingXOR(data, knownPlaintext []byte, keyLength int) (RepeatingXORResult, error)

func DecryptAES(ciphertext, key, iv []byte) ([]byte, error)
func PKCS7Unpad(data []byte, blockSize int) ([]byte, error)
```

`SingleByteCandidate` contains `Key`, `Score`, and `Plaintext`.
`RepeatingXORResult` contains `Key`, `Plaintext`, `Method`, `Heuristic`, and
`HeuristicDescription`. Its method is `known-plaintext` or `frequency-analysis`.
Returned plaintext/key slices do not alias the caller's input. Ranking allocates
a plaintext copy for every candidate, so its memory use grows with
`256 * len(input)`.

These helpers perform unauthenticated cryptanalysis/decryption only. They do not
identify encodings, decompress output, validate semantic plaintext, or replace
an authenticated cryptographic protocol.
