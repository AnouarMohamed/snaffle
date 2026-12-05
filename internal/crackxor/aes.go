package crackxor

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

// DecryptAES decrypts padded AES ciphertext with a known 16-, 24-, or 32-byte
// key. A nil or empty IV selects ECB; a non-empty IV selects CBC and must be
// exactly aes.BlockSize bytes. Ciphertext must be non-empty and block aligned.
// PKCS#7 padding is mandatory and strictly validated; invalid padding is an
// error rather than a reason to return unverified plaintext.
func DecryptAES(ciphertext, key, iv []byte) ([]byte, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, fmt.Errorf("AES: invalid key length %d (want 16, 24, or 32 bytes)", len(key))
	}
	if len(ciphertext) == 0 {
		return nil, errors.New("AES: ciphertext is empty")
	}
	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("AES: ciphertext length %d is not a multiple of %d", len(ciphertext), aes.BlockSize)
	}
	if len(iv) != 0 && len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("AES-CBC: invalid IV length %d (want %d bytes)", len(iv), aes.BlockSize)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES: create cipher: %w", err)
	}
	padded := make([]byte, len(ciphertext))
	if len(iv) == 0 {
		for offset := 0; offset < len(ciphertext); offset += aes.BlockSize {
			block.Decrypt(padded[offset:offset+aes.BlockSize], ciphertext[offset:offset+aes.BlockSize])
		}
	} else {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, ciphertext)
	}

	plaintext, err := PKCS7Unpad(padded, aes.BlockSize)
	if err != nil {
		return nil, fmt.Errorf("AES: invalid PKCS#7 padding: %w", err)
	}
	return plaintext, nil
}

// PKCS7Unpad strictly validates and removes PKCS#7 padding. The input must be
// non-empty and a multiple of blockSize, blockSize must be between 1 and 255,
// and every padding byte must equal the padding length. The returned slice is
// a copy and never aliases data.
func PKCS7Unpad(data []byte, blockSize int) ([]byte, error) {
	if blockSize < 1 || blockSize > 255 {
		return nil, fmt.Errorf("PKCS#7: invalid block size %d (want 1..255)", blockSize)
	}
	if len(data) == 0 {
		return nil, errors.New("PKCS#7: padded data is empty")
	}
	if len(data)%blockSize != 0 {
		return nil, fmt.Errorf("PKCS#7: data length %d is not a multiple of block size %d", len(data), blockSize)
	}

	paddingLength := int(data[len(data)-1])
	if paddingLength == 0 {
		return nil, errors.New("PKCS#7: padding length is zero")
	}
	if paddingLength > blockSize || paddingLength > len(data) {
		return nil, fmt.Errorf("PKCS#7: padding length %d exceeds block size or data length", paddingLength)
	}
	for _, b := range data[len(data)-paddingLength:] {
		if int(b) != paddingLength {
			return nil, errors.New("PKCS#7: inconsistent padding bytes")
		}
	}

	plaintext := make([]byte, len(data)-paddingLength)
	copy(plaintext, data[:len(data)-paddingLength])
	return plaintext, nil
}
