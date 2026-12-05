package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snaffle/internal/crackxor"
)

func writeInputForTest(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write test input: %v", err)
	}
	return path
}

func encryptCLIForTest(t *testing.T, plaintext, key, iv []byte) []byte {
	t.Helper()
	paddingLength := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(paddingLength)}, paddingLength)...)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(padded))
	if len(iv) == 0 {
		for offset := 0; offset < len(padded); offset += aes.BlockSize {
			block.Encrypt(ciphertext[offset:offset+aes.BlockSize], padded[offset:offset+aes.BlockSize])
		}
	} else {
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	}
	return ciphertext
}

func TestRunSingle(t *testing.T) {
	t.Parallel()
	plaintext := bytes.Repeat([]byte("A printable English sentence used to test the command. "), 4)
	input := writeInputForTest(t, crackxor.SingleByteXOR(plaintext, 0x42))
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-in", input, "-m", "single"}, &stdout, &stderr); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), plaintext) {
		t.Fatalf("stdout = %q, want %q", stdout.Bytes(), plaintext)
	}
	if !strings.Contains(stderr.String(), "key=0x42") {
		t.Fatalf("stderr does not show the selected key: %q", stderr.String())
	}
}

func TestRunRepeatKnownPlaintext(t *testing.T) {
	t.Parallel()
	plaintext := []byte("flag{known_plaintext_command_test}")
	key := []byte("flag{")
	ciphertext, err := crackxor.XORRepeatingKey(plaintext, key)
	if err != nil {
		t.Fatal(err)
	}
	input := writeInputForTest(t, ciphertext)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-in", input, "-m", "repeat", "-known", string(key)}, &stdout, &stderr); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), plaintext) {
		t.Fatalf("stdout = %q, want %q", stdout.Bytes(), plaintext)
	}
	if !strings.Contains(stderr.String(), "method = known-plaintext") || strings.Contains(stderr.String(), "heuristic result") {
		t.Fatalf("unexpected known-plaintext diagnostics: %q", stderr.String())
	}
}

func TestRunRepeatFrequencyIsExplicit(t *testing.T) {
	t.Parallel()
	plaintext := bytes.Repeat([]byte{' '}, 90)
	key := []byte{1, 2, 3}
	ciphertext, err := crackxor.XORRepeatingKey(plaintext, key)
	if err != nil {
		t.Fatal(err)
	}
	input := writeInputForTest(t, ciphertext)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-in", input, "-m", "repeat", "-known", "x", "-klen", "3"}, &stdout, &stderr); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), plaintext) {
		t.Fatalf("stdout = %x, want %x", stdout.Bytes(), plaintext)
	}
	if !strings.Contains(stderr.String(), "method = frequency-analysis") || !strings.Contains(stderr.String(), "heuristic result") {
		t.Fatalf("frequency heuristic was not reported: %q", stderr.String())
	}
}

func TestRunAESModes(t *testing.T) {
	t.Parallel()
	plaintext := []byte("known-key AES CLI test")
	key := []byte("0123456789abcdef")
	iv := []byte("fedcba9876543210")
	for _, mode := range []string{"ECB", "CBC"} {
		t.Run(mode, func(t *testing.T) {
			modeIV := iv
			if mode == "ECB" {
				modeIV = nil
			}
			input := writeInputForTest(t, encryptCLIForTest(t, plaintext, key, modeIV))
			args := []string{"-in", input, "-m", "aes", "-key", "30313233343536373839616263646566"}
			if mode == "CBC" {
				args = append(args, "-iv", "66656463626139383736353433323130")
			}
			var stdout, stderr bytes.Buffer
			if err := run(args, &stdout, &stderr); err != nil {
				t.Fatalf("run() error: %v", err)
			}
			if !bytes.Equal(stdout.Bytes(), plaintext) {
				t.Fatalf("stdout = %q, want %q", stdout.Bytes(), plaintext)
			}
		})
	}
}

func TestRunWritesOutputFile(t *testing.T) {
	t.Parallel()
	plaintext := bytes.Repeat([]byte("Printable text for the output file test. "), 3)
	input := writeInputForTest(t, crackxor.SingleByteXOR(plaintext, 0x23))
	output := filepath.Join(t.TempDir(), "plaintext.bin")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-in", input, "-out", output}, &stdout, &stderr); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.Bytes())
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("output file = %q, want %q", got, plaintext)
	}
	if !strings.Contains(stderr.String(), "wrote") {
		t.Fatalf("missing output diagnostic: %q", stderr.String())
	}
}

func TestRunReturnsErrors(t *testing.T) {
	t.Parallel()
	input := writeInputForTest(t, []byte{1, 2, 3})
	emptyInput := writeInputForTest(t, nil)
	tests := []struct {
		name string
		args []string
	}{
		{name: "missing input", args: nil},
		{name: "unexpected positional argument", args: []string{"-in", input, "extra"}},
		{name: "unknown mode", args: []string{"-in", input, "-m", "unknown"}},
		{name: "missing file", args: []string{"-in", filepath.Join(t.TempDir(), "missing")}},
		{name: "empty single input", args: []string{"-in", emptyInput, "-m", "single"}},
		{name: "invalid repeat key length", args: []string{"-in", input, "-m", "repeat", "-klen", "4"}},
		{name: "invalid key hex", args: []string{"-in", input, "-m", "aes", "-key", "not-hex"}},
		{name: "invalid key length", args: []string{"-in", input, "-m", "aes", "-key", "00"}},
		{name: "invalid IV hex", args: []string{"-in", input, "-m", "aes", "-key", "00000000000000000000000000000000", "-iv", "x"}},
		{name: "unaligned AES input", args: []string{"-in", input, "-m", "aes", "-key", "00000000000000000000000000000000"}},
		{name: "invalid flag", args: []string{"-klen", "not-an-integer"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if err := run(test.args, &stdout, &stderr); err == nil {
				t.Fatal("run() returned no error")
			}
		})
	}
}

func TestRunHelp(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	err := run([]string{"-h"}, &stdout, &stderr)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("run(-h) error = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(stderr.String(), "Usage of crackxor") {
		t.Fatalf("help output = %q", stderr.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("test write failure")
}

func TestRunReturnsOutputErrors(t *testing.T) {
	t.Parallel()
	input := writeInputForTest(t, []byte("printable plaintext"))
	var stderr bytes.Buffer
	if err := run([]string{"-in", input}, failingWriter{}, &stderr); err == nil || !strings.Contains(err.Error(), "write stdout") {
		t.Fatalf("run() output error = %v", err)
	}
}
