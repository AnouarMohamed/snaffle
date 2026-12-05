package crackxor

import (
	"bytes"
	"testing"
)

func TestSingleByteXORKnownVector(t *testing.T) {
	t.Parallel()
	data := []byte{0x00, 0x01, 0x55, 0xaa, 0xff}
	got := SingleByteXOR(data, 0xaa)
	want := []byte{0xaa, 0xab, 0xff, 0x00, 0x55}
	if !bytes.Equal(got, want) {
		t.Fatalf("SingleByteXOR() = %x, want %x", got, want)
	}
	got[0] ^= 0xff
	if data[0] != 0x00 {
		t.Fatal("SingleByteXOR result aliases its input")
	}
	if empty := SingleByteXOR(nil, 0xff); len(empty) != 0 {
		t.Fatalf("SingleByteXOR(nil) returned %x", empty)
	}
}

func TestRankSingleByteXOR(t *testing.T) {
	t.Parallel()
	plaintext := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog. This is printable English text.\n"), 4)
	ciphertext := SingleByteXOR(plaintext, 0x5a)
	candidates, err := RankSingleByteXOR(ciphertext)
	if err != nil {
		t.Fatalf("RankSingleByteXOR() error: %v", err)
	}
	if len(candidates) != 256 {
		t.Fatalf("got %d candidates, want 256", len(candidates))
	}
	if candidates[0].Key != 0x5a || !bytes.Equal(candidates[0].Plaintext, plaintext) {
		t.Fatalf("best candidate = key 0x%02x %q", candidates[0].Key, candidates[0].Plaintext)
	}

	var seen [256]bool
	for i, candidate := range candidates {
		seen[candidate.Key] = true
		if i > 0 {
			previous := candidates[i-1]
			if previous.Score < candidate.Score {
				t.Fatalf("candidates not sorted at %d: %f < %f", i, previous.Score, candidate.Score)
			}
			if previous.Score == candidate.Score && previous.Key > candidate.Key {
				t.Fatalf("equal-score candidates not sorted by key at %d", i)
			}
		}
	}
	for key, ok := range seen {
		if !ok {
			t.Errorf("key 0x%02x is missing", key)
		}
	}
}

func TestRankSingleByteXOREmpty(t *testing.T) {
	t.Parallel()
	if _, err := RankSingleByteXOR(nil); err == nil {
		t.Fatal("RankSingleByteXOR(nil) returned no error")
	}
	if score := ScorePlaintext(nil); score != 0 {
		t.Fatalf("ScorePlaintext(nil) = %f, want 0", score)
	}
}

func TestXORRepeatingKeyKnownVector(t *testing.T) {
	t.Parallel()
	data := []byte("abcdefg")
	key := []byte{0x01, 0x02, 0x03}
	got, err := XORRepeatingKey(data, key)
	if err != nil {
		t.Fatalf("XORRepeatingKey() error: %v", err)
	}
	want := []byte{'a' ^ 0x01, 'b' ^ 0x02, 'c' ^ 0x03, 'd' ^ 0x01, 'e' ^ 0x02, 'f' ^ 0x03, 'g' ^ 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("XORRepeatingKey() = %x, want %x", got, want)
	}
	got[0] = 0
	if data[0] != 'a' {
		t.Fatal("XORRepeatingKey result aliases its input")
	}
}

func TestXORRepeatingKeyRejectsEmptyInputs(t *testing.T) {
	t.Parallel()
	if _, err := XORRepeatingKey(nil, []byte{1}); err == nil {
		t.Error("empty data returned no error")
	}
	if _, err := XORRepeatingKey([]byte{1}, nil); err == nil {
		t.Error("empty key returned no error")
	}
}

func TestRecoverRepeatingXORKnownPlaintext(t *testing.T) {
	t.Parallel()
	plaintext := []byte("flag{this_is_a_known_plaintext_recovery_vector}")
	key := []byte("flag{")
	ciphertext, err := XORRepeatingKey(plaintext, key)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name      string
		known     []byte
		keyLength int
	}{
		{name: "infer key length", known: key, keyLength: 0},
		{name: "explicit key length", known: key, keyLength: len(key)},
		{name: "only key-length prefix needed", known: []byte("flag{unused suffix"), keyLength: len(key)},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := RecoverRepeatingXOR(ciphertext, test.known, test.keyLength)
			if err != nil {
				t.Fatalf("RecoverRepeatingXOR() error: %v", err)
			}
			if !bytes.Equal(result.Key, key) || !bytes.Equal(result.Plaintext, plaintext) {
				t.Fatalf("got key %q plaintext %q", result.Key, result.Plaintext)
			}
			if result.Method != MethodKnownPlaintext || result.Heuristic || result.HeuristicDescription != "" {
				t.Fatalf("unexpected recovery metadata: %+v", result)
			}
		})
	}
}

func TestRecoverRepeatingXORFrequency(t *testing.T) {
	t.Parallel()
	plaintext := bytes.Repeat([]byte{' '}, 300)
	key := []byte{0x01, 0x20, 0xff}
	ciphertext, err := XORRepeatingKey(plaintext, key)
	if err != nil {
		t.Fatal(err)
	}

	result, err := RecoverRepeatingXOR(ciphertext, []byte("x"), len(key))
	if err != nil {
		t.Fatalf("RecoverRepeatingXOR() error: %v", err)
	}
	if !bytes.Equal(result.Key, key) || !bytes.Equal(result.Plaintext, plaintext) {
		t.Fatalf("got key %x plaintext %x", result.Key, result.Plaintext)
	}
	if result.Method != MethodFrequency || !result.Heuristic || result.HeuristicDescription != FrequencyHeuristic {
		t.Fatalf("frequency fallback was not explicit: %+v", result)
	}
}

func TestRecoverRepeatingXORFrequencyWithoutKnownPlaintext(t *testing.T) {
	t.Parallel()
	result, err := RecoverRepeatingXOR([]byte{0x00, 0x00, 0x01, 0x01}, nil, 2)
	if err != nil {
		t.Fatalf("RecoverRepeatingXOR() error: %v", err)
	}
	// Each column has a two-way tie, so the lowest ciphertext byte (zero)
	// wins and the guessed key byte is zero XOR space.
	if !bytes.Equal(result.Key, []byte{' ', ' '}) {
		t.Fatalf("tie-breaking key = %x, want 2020", result.Key)
	}
	if !result.Heuristic || result.Method != MethodFrequency {
		t.Fatalf("missing heuristic metadata: %+v", result)
	}
}

func TestRecoverRepeatingXORRejectsMalformedInputs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		data      []byte
		known     []byte
		keyLength int
	}{
		{name: "empty data", data: nil, known: []byte("x"), keyLength: 1},
		{name: "negative key length", data: []byte("abc"), known: []byte("x"), keyLength: -1},
		{name: "zero length without known plaintext", data: []byte("abc"), known: nil, keyLength: 0},
		{name: "key longer than data", data: []byte("abc"), known: nil, keyLength: 4},
		{name: "known plaintext out of bounds", data: []byte("abc"), known: []byte("abcd"), keyLength: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := RecoverRepeatingXOR(test.data, test.known, test.keyLength); err == nil {
				t.Fatal("RecoverRepeatingXOR() returned no error")
			}
		})
	}
}
