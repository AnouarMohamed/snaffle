// crackxor is a CTF/lab helper for XOR analysis and known-key AES decryption.
package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"snaffle/internal/crackxor"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "crackxor:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("crackxor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	in := flags.String("in", "", "input file (raw stream bytes)")
	mode := flags.String("m", "single", "single | repeat | aes")
	known := flags.String("known", "flag{", "known plaintext at the start of the stream (repeat mode)")
	keyLength := flags.Int("klen", 0, "repeating key length (0 = len(known); > len(known) uses frequency guesses)")
	keyHex := flags.String("key", "", "hex key (aes mode)")
	ivHex := flags.String("iv", "", "hex IV (aes-cbc; empty = ECB)")
	out := flags.String("out", "", "write result to file (default stdout)")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage of %s:\n", flags.Name())
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", flags.Args())
	}
	if *in == "" {
		flags.Usage()
		return errors.New("-in is required")
	}

	data, err := os.ReadFile(*in)
	if err != nil {
		return fmt.Errorf("read %s: %w", *in, err)
	}

	var result []byte
	switch *mode {
	case "single":
		candidates, err := crackxor.RankSingleByteXOR(data)
		if err != nil {
			return err
		}
		for i := 0; i < 5 && i < len(candidates); i++ {
			candidate := candidates[i]
			previewLength := 120
			if len(candidate.Plaintext) < previewLength {
				previewLength = len(candidate.Plaintext)
			}
			fmt.Fprintf(stderr, "[%d] key=0x%02x score=%.2f %q\n", i, candidate.Key, candidate.Score, candidate.Plaintext[:previewLength])
		}
		result = candidates[0].Plaintext
	case "repeat":
		recovered, err := crackxor.RecoverRepeatingXOR(data, []byte(*known), *keyLength)
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr, "[+] method = %s\n", recovered.Method)
		if recovered.Heuristic {
			fmt.Fprintf(stderr, "[!] heuristic result: %s\n", recovered.HeuristicDescription)
		}
		fmt.Fprintf(stderr, "[+] key = %q (hex: %x)\n", recovered.Key, recovered.Key)
		result = recovered.Plaintext
	case "aes":
		key, err := decodeHexFlag("key", *keyHex)
		if err != nil {
			return err
		}
		iv, err := decodeHexFlag("iv", *ivHex)
		if err != nil {
			return err
		}
		result, err = crackxor.DecryptAES(data, key, iv)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown mode %q (want single, repeat, or aes)", *mode)
	}

	if *out != "" {
		if err := os.WriteFile(*out, result, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", *out, err)
		}
		fmt.Fprintf(stderr, "[+] wrote %d bytes to %s\n", len(result), *out)
		return nil
	}
	if _, err := stdout.Write(result); err != nil {
		return fmt.Errorf("write stdout: %w", err)
	}
	return nil
}

func decodeHexFlag(name, value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode -%s as hex: %w", name, err)
	}
	return decoded, nil
}
