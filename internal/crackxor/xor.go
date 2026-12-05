// Package crackxor provides helpers for analyzing XOR-obfuscated data and
// decrypting known-key AES data. Its recovery functions are cryptanalysis
// helpers, not authenticated decryption: candidate plaintexts and recovered
// keys must be verified by the caller.
package crackxor

import (
	"errors"
	"fmt"
	"sort"
)

// SingleByteCandidate is one possible single-byte XOR decryption.
type SingleByteCandidate struct {
	Key       byte
	Score     float64
	Plaintext []byte
}

// SingleByteXOR returns data XORed with key. An empty input produces an empty
// result. The returned slice never aliases data.
func SingleByteXOR(data []byte, key byte) []byte {
	plaintext := make([]byte, len(data))
	for i, b := range data {
		plaintext[i] = b ^ key
	}
	return plaintext
}

// ScorePlaintext scores how closely data resembles printable English text.
// Higher scores are better. This is deliberately a small heuristic, not a
// language model or a correctness check. Empty input has score zero.
func ScorePlaintext(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}

	var score float64
	for _, b := range data {
		switch {
		case b == ' ':
			score += 2
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
			score++
		case b == '\n' || b == '\t' || b == '\r':
			score++
		case b >= 0x20 && b < 0x7f:
			score += 0.2
		default:
			score -= 3
		}
	}
	return score / float64(len(data))
}

// RankSingleByteXOR tries all 256 single-byte XOR keys and returns candidates
// from highest to lowest plaintext score. Ties are ordered by ascending key so
// results are deterministic. Every candidate owns its plaintext slice.
func RankSingleByteXOR(data []byte) ([]SingleByteCandidate, error) {
	if len(data) == 0 {
		return nil, errors.New("single-byte XOR: input data is empty")
	}

	candidates := make([]SingleByteCandidate, 0, 256)
	for key := 0; key < 256; key++ {
		plaintext := SingleByteXOR(data, byte(key))
		candidates = append(candidates, SingleByteCandidate{
			Key:       byte(key),
			Score:     ScorePlaintext(plaintext),
			Plaintext: plaintext,
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score == candidates[j].Score {
			return candidates[i].Key < candidates[j].Key
		}
		return candidates[i].Score > candidates[j].Score
	})
	return candidates, nil
}

// RepeatingXORResult describes a repeating-key XOR recovery attempt.
type RepeatingXORResult struct {
	Key       []byte
	Plaintext []byte

	// Method is either MethodKnownPlaintext or MethodFrequency.
	Method string
	// Heuristic is true when any part of the result depends on a guessing
	// heuristic rather than known plaintext.
	Heuristic bool
	// HeuristicDescription explains the guess when Heuristic is true.
	HeuristicDescription string
}

const (
	// MethodKnownPlaintext indicates key recovery solely from known plaintext.
	MethodKnownPlaintext = "known-plaintext"
	// MethodFrequency indicates key recovery using the space-frequency guess.
	MethodFrequency = "frequency-analysis"

	// FrequencyHeuristic describes the assumptions and tie breaking used by
	// frequency-based repeating-key recovery.
	FrequencyHeuristic = "frequency guess: each key byte assumes the most frequent ciphertext byte in its column decodes to ASCII space (0x20); ties choose the lowest ciphertext byte"
)

// XORRepeatingKey returns data XORed with a non-empty repeating key. Both data
// and key must be non-empty. The returned slice never aliases data.
func XORRepeatingKey(data, key []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("repeating XOR: input data is empty")
	}
	if len(key) == 0 {
		return nil, errors.New("repeating XOR: key is empty")
	}

	plaintext := make([]byte, len(data))
	for i, b := range data {
		plaintext[i] = b ^ key[i%len(key)]
	}
	return plaintext, nil
}

// RecoverRepeatingXOR recovers a repeating XOR key and decrypts data.
//
// A positive keyLength must not exceed len(data). If keyLength is zero, it is
// inferred from len(knownPlaintext); negative lengths and an inferred length of
// zero are invalid. Known plaintext is aligned with the start of data and with
// the start of the key. Consequently, knownPlaintext must fit within data.
//
// To preserve the original tool's behavior, known plaintext is used only when
// keyLength <= len(knownPlaintext); only its first keyLength bytes are needed.
// If keyLength is greater than len(knownPlaintext), knownPlaintext is ignored
// and every key byte is recovered with MethodFrequency. Frequency recovery
// assumes the most common plaintext byte in every key column is ASCII space.
// The returned Method, Heuristic, and HeuristicDescription fields make that
// fallback explicit. Neither recovery method authenticates the plaintext.
func RecoverRepeatingXOR(data, knownPlaintext []byte, keyLength int) (RepeatingXORResult, error) {
	var result RepeatingXORResult
	if len(data) == 0 {
		return result, errors.New("repeating XOR recovery: input data is empty")
	}
	if keyLength < 0 {
		return result, fmt.Errorf("repeating XOR recovery: key length %d is negative", keyLength)
	}
	if keyLength == 0 {
		keyLength = len(knownPlaintext)
		if keyLength == 0 {
			return result, errors.New("repeating XOR recovery: key length is zero and known plaintext is empty")
		}
	}
	if keyLength > len(data) {
		return result, fmt.Errorf("repeating XOR recovery: key length %d exceeds input length %d", keyLength, len(data))
	}
	if len(knownPlaintext) > len(data) {
		return result, fmt.Errorf("repeating XOR recovery: known plaintext length %d exceeds input length %d", len(knownPlaintext), len(data))
	}

	key := make([]byte, keyLength)
	if keyLength <= len(knownPlaintext) {
		for i := range key {
			key[i] = data[i] ^ knownPlaintext[i]
		}
		result.Method = MethodKnownPlaintext
	} else {
		for column := 0; column < keyLength; column++ {
			var counts [256]int
			for i := column; i < len(data); i += keyLength {
				counts[data[i]]++
			}

			mostCommon := 0
			for b := 1; b < len(counts); b++ {
				// Strictly greater preserves the lowest byte on ties.
				if counts[b] > counts[mostCommon] {
					mostCommon = b
				}
			}
			key[column] = byte(mostCommon) ^ ' '
		}
		result.Method = MethodFrequency
		result.Heuristic = true
		result.HeuristicDescription = FrequencyHeuristic
	}

	plaintext, err := XORRepeatingKey(data, key)
	if err != nil {
		return RepeatingXORResult{}, err
	}
	result.Key = key
	result.Plaintext = plaintext
	return result, nil
}
