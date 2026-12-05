package crackxor

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"testing"
)

func decodeHexForTest(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("invalid test hex: %v", err)
	}
	return decoded
}

func padForTest(plaintext []byte) []byte {
	paddingLength := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append([]byte(nil), plaintext...)
	return append(padded, bytes.Repeat([]byte{byte(paddingLength)}, paddingLength)...)
}

func encryptForTest(t *testing.T, plaintext, key, iv []byte) []byte {
	t.Helper()
	if len(plaintext)%aes.BlockSize != 0 {
		t.Fatal("test plaintext is not block aligned")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher() error: %v", err)
	}
	ciphertext := make([]byte, len(plaintext))
	if len(iv) == 0 {
		for offset := 0; offset < len(plaintext); offset += aes.BlockSize {
			block.Encrypt(ciphertext[offset:offset+aes.BlockSize], plaintext[offset:offset+aes.BlockSize])
		}
	} else {
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plaintext)
	}
	return ciphertext
}

func TestDecryptAESECBKnownVector(t *testing.T) {
	t.Parallel()
	// FIPS-197, Appendix B, AES-128 example. The second block is mandatory
	// full-block PKCS#7 padding and is encrypted with the same standard cipher.
	key := decodeHexForTest(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := decodeHexForTest(t, "00112233445566778899aabbccddeeff")
	ciphertext := encryptForTest(t, padForTest(plaintext), key, nil)
	wantFirstBlock := decodeHexForTest(t, "69c4e0d86a7b0430d8cdb78070b4c55a")
	if !bytes.Equal(ciphertext[:aes.BlockSize], wantFirstBlock) {
		t.Fatalf("test vector encryption mismatch: got %x, want %x", ciphertext[:aes.BlockSize], wantFirstBlock)
	}

	got, err := DecryptAES(ciphertext, key, nil)
	if err != nil {
		t.Fatalf("DecryptAES() error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("DecryptAES() = %x, want %x", got, plaintext)
	}
}

func TestDecryptAESCBCKnownVector(t *testing.T) {
	t.Parallel()
	// NIST SP 800-38A, F.2.1 CBC-AES128.Encrypt, first block. A full padding
	// block is appended because DecryptAES deliberately requires PKCS#7.
	key := decodeHexForTest(t, "2b7e151628aed2a6abf7158809cf4f3c")
	iv := decodeHexForTest(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := decodeHexForTest(t, "6bc1bee22e409f96e93d7e117393172a")
	ciphertext := encryptForTest(t, padForTest(plaintext), key, iv)
	wantFirstBlock := decodeHexForTest(t, "7649abac8119b246cee98e9b12e9197d")
	if !bytes.Equal(ciphertext[:aes.BlockSize], wantFirstBlock) {
		t.Fatalf("test vector encryption mismatch: got %x, want %x", ciphertext[:aes.BlockSize], wantFirstBlock)
	}

	got, err := DecryptAES(ciphertext, key, iv)
	if err != nil {
		t.Fatalf("DecryptAES() error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("DecryptAES() = %x, want %x", got, plaintext)
	}
}

func TestDecryptAESAcceptedKeyLengths(t *testing.T) {
	t.Parallel()
	plaintext := []byte("known-key AES test")
	for _, keyLength := range []int{16, 24, 32} {
		t.Run(string(rune('A'+keyLength/8-2)), func(t *testing.T) {
			key := bytes.Repeat([]byte{byte(keyLength)}, keyLength)
			iv := bytes.Repeat([]byte{0xa5}, aes.BlockSize)
			for _, mode := range []string{"ECB", "CBC"} {
				t.Run(mode, func(t *testing.T) {
					modeIV := iv
					if mode == "ECB" {
						modeIV = nil
					}
					ciphertext := encryptForTest(t, padForTest(plaintext), key, modeIV)
					got, err := DecryptAES(ciphertext, key, modeIV)
					if err != nil {
						t.Fatalf("DecryptAES() error: %v", err)
					}
					if !bytes.Equal(got, plaintext) {
						t.Fatalf("DecryptAES() = %q, want %q", got, plaintext)
					}
				})
			}
		})
	}
}

func TestDecryptAESRejectsMalformedInputs(t *testing.T) {
	t.Parallel()
	validKey := make([]byte, 16)
	validIV := make([]byte, 16)
	validCiphertext := make([]byte, 16)

	for _, keyLength := range []int{0, 1, 15, 17, 31, 33} {
		t.Run("key length", func(t *testing.T) {
			if _, err := DecryptAES(validCiphertext, make([]byte, keyLength), nil); err == nil {
				t.Fatalf("key length %d returned no error", keyLength)
			}
		})
	}
	for _, ivLength := range []int{1, 15, 17, 32} {
		t.Run("IV length", func(t *testing.T) {
			if _, err := DecryptAES(validCiphertext, validKey, make([]byte, ivLength)); err == nil {
				t.Fatalf("IV length %d returned no error", ivLength)
			}
		})
	}
	for _, ciphertextLength := range []int{0, 1, 15, 17, 31, 33} {
		t.Run("ciphertext length", func(t *testing.T) {
			if _, err := DecryptAES(make([]byte, ciphertextLength), validKey, nil); err == nil {
				t.Fatalf("ciphertext length %d returned no error", ciphertextLength)
			}
			if _, err := DecryptAES(make([]byte, ciphertextLength), validKey, validIV); err == nil {
				t.Fatalf("CBC ciphertext length %d returned no error", ciphertextLength)
			}
		})
	}
}

func TestDecryptAESRejectsInvalidPadding(t *testing.T) {
	t.Parallel()
	key := make([]byte, 16)
	invalidPaddedPlaintexts := map[string][]byte{
		"zero padding length": make([]byte, aes.BlockSize),
		"inconsistent bytes": func() []byte {
			data := bytes.Repeat([]byte{'A'}, aes.BlockSize)
			data[len(data)-1] = 2
			return data
		}(),
		"padding longer than block": func() []byte {
			data := bytes.Repeat([]byte{0x11}, aes.BlockSize)
			return data
		}(),
	}
	for name, padded := range invalidPaddedPlaintexts {
		t.Run(name, func(t *testing.T) {
			ciphertext := encryptForTest(t, padded, key, nil)
			if _, err := DecryptAES(ciphertext, key, nil); err == nil {
				t.Fatal("DecryptAES() returned no padding error")
			}
		})
	}
}

func TestPKCS7UnpadValid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		data      []byte
		blockSize int
		want      []byte
	}{
		{name: "one byte", data: append([]byte("YELLOW SUBMARIN"), 1), blockSize: 16, want: []byte("YELLOW SUBMARIN")},
		{name: "full block", data: bytes.Repeat([]byte{16}, 16), blockSize: 16, want: []byte{}},
		{name: "partial block", data: []byte{'a', 'b', 2, 2}, blockSize: 4, want: []byte("ab")},
		{name: "single byte block", data: []byte{1}, blockSize: 1, want: []byte{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			original := append([]byte(nil), test.data...)
			got, err := PKCS7Unpad(test.data, test.blockSize)
			if err != nil {
				t.Fatalf("PKCS7Unpad() error: %v", err)
			}
			if !bytes.Equal(got, test.want) {
				t.Fatalf("PKCS7Unpad() = %x, want %x", got, test.want)
			}
			if !bytes.Equal(test.data, original) {
				t.Fatal("PKCS7Unpad modified its input")
			}
		})
	}
}

func TestPKCS7UnpadRejectsMalformedInputs(t *testing.T) {
	t.Parallel()
	inconsistent := bytes.Repeat([]byte{'A'}, 16)
	inconsistent[15] = 2
	tooLong := bytes.Repeat([]byte{17}, 16)
	tests := []struct {
		name      string
		data      []byte
		blockSize int
	}{
		{name: "zero block size", data: []byte{1}, blockSize: 0},
		{name: "negative block size", data: []byte{1}, blockSize: -1},
		{name: "block size over 255", data: []byte{1}, blockSize: 256},
		{name: "empty data", data: nil, blockSize: 16},
		{name: "unaligned data", data: []byte{1, 2, 3}, blockSize: 4},
		{name: "zero padding", data: make([]byte, 16), blockSize: 16},
		{name: "padding exceeds block", data: tooLong, blockSize: 16},
		{name: "inconsistent padding", data: inconsistent, blockSize: 16},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := PKCS7Unpad(test.data, test.blockSize); err == nil {
				t.Fatal("PKCS7Unpad() returned no error")
			}
		})
	}
}
