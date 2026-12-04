// crackxor — CTF helper to decrypt captured streams.
//
//	-m single : brute-force single-byte XOR, ranked by printable score
//	-m repeat : repeating-key XOR; recover key from known plaintext and/or
//	            per-column frequency analysis (assumes most common byte = ' ')
//	-m aes    : AES-ECB/CBC decryption with a known hex key (+ optional hex IV)
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"sort"
)

func main() {
	in := flag.String("in", "", "input file (raw stream bytes)")
	mode := flag.String("m", "single", "single | repeat | aes")
	known := flag.String("known", "flag{", "known plaintext (repeat mode)")
	klen := flag.Int("klen", 0, "key length for repeat mode (0 = len(known); if > len(known), frequency analysis kicks in)")
	keyHex := flag.String("key", "", "hex key (aes mode)")
	ivHex := flag.String("iv", "", "hex iv (aes-cbc; empty = ECB)")
	out := flag.String("out", "", "write result to file (default stdout)")
	flag.Parse()

	if *in == "" {
		flag.Usage()
		os.Exit(1)
	}
	data, err := os.ReadFile(*in)
	must(err)

	var res []byte
	switch *mode {
	case "single":
		res = crackSingle(data)
	case "repeat":
		res = crackRepeat(data, []byte(*known), *klen)
	case "aes":
		res = aesDec(data, *keyHex, *ivHex)
	default:
		fmt.Fprintln(os.Stderr, "unknown mode:", *mode)
		os.Exit(1)
	}

	if *out != "" {
		must(os.WriteFile(*out, res, 0o600))
		fmt.Fprintf(os.Stderr, "[+] wrote %d bytes to %s\n", len(res), *out)
		return
	}
	os.Stdout.Write(res)
}

func crackSingle(d []byte) []byte {
	type cand struct {
		k  byte
		s  float64
		pt []byte
	}
	var cands []cand
	for k := 0; k < 256; k++ {
		pt := make([]byte, len(d))
		for i, b := range d {
			pt[i] = b ^ byte(k)
		}
		cands = append(cands, cand{byte(k), score(pt), pt})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].s > cands[j].s })
	for i := 0; i < 5 && i < len(cands); i++ {
		c := cands[i]
		n := 120
		if len(c.pt) < n {
			n = len(c.pt)
		}
		fmt.Fprintf(os.Stderr, "[%d] key=0x%02x score=%.2f %q\n", i, c.k, c.s, c.pt[:n])
	}
	return cands[0].pt
}

func crackRepeat(d, known []byte, klen int) []byte {
	if klen <= 0 {
		klen = len(known)
	}
	if klen > len(known) {
		known = nil // not enough known plaintext -> frequency analysis only
	}
	key := make([]byte, klen)
	if known != nil {
		for i := 0; i < klen; i++ {
			key[i] = d[i] ^ known[i]
		}
	}
	for i := 0; i < klen; i++ {
		if known != nil {
			continue
		}
		var counts [256]int
		for j := i; j < len(d); j += klen {
			counts[d[j]]++
		}
		best, bi := 0, 0
		for c, n := range counts {
			if n > best {
				best, bi = n, c
			}
		}
		key[i] = byte(bi) ^ 0x20 // assume most common byte is space
	}
	fmt.Fprintf(os.Stderr, "[+] key = %q (hex: %x)\n", key, key)
	pt := make([]byte, len(d))
	for i, b := range d {
		pt[i] = b ^ key[i%len(key)]
	}
	return pt
}

func aesDec(d []byte, keyHex, ivHex string) []byte {
	key, err := hex.DecodeString(keyHex)
	must(err)
	block, err := aes.NewCipher(key)
	must(err)

	if ivHex == "" {
		pt := make([]byte, len(d))
		if len(d)%aes.BlockSize != 0 {
			fmt.Fprintln(os.Stderr, "[!] length not a multiple of 16 — truncated ECB?")
		}
		for i := 0; i+aes.BlockSize <= len(d); i += aes.BlockSize {
			block.Decrypt(pt[i:i+aes.BlockSize], d[i:i+aes.BlockSize])
		}
		return pkcs7(pt)
	}

	iv, err := hex.DecodeString(ivHex)
	must(err)
	pt := make([]byte, len(d))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, d)
	return pkcs7(pt)
}

func pkcs7(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	n := int(b[len(b)-1])
	if n > 0 && n <= 16 && n <= len(b) {
		ok := true
		for _, c := range b[len(b)-n:] {
			if int(c) != n {
				ok = false
			}
		}
		if ok {
			return b[:len(b)-n]
		}
	}
	return b
}

func score(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var s float64
	for _, c := range b {
		switch {
		case c == ' ':
			s += 2
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			s++
		case c == '\n' || c == '\t' || c == '\r':
			s++
		case c >= 0x20 && c < 0x7f:
			s += 0.2
		default:
			s -= 3
		}
	}
	return s / float64(len(b))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}
