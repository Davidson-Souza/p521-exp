// Built inside the exact pinned libp521 checkout by build_go.py.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/roasbeef/libp521/bip32"
	"github.com/roasbeef/libp521/internal/curve"
)

const maxFrame = 16384

// Malformed IPC is an infrastructure error, not a cryptographic rejection.
func execute(op byte, fields [][]byte, out []byte) (int, error) {
	out[0] = 0
	switch op {
	case 0:
		if len(fields) < 2 || len(fields[0]) != 4 {
			return 0, fmt.Errorf("invalid expand fields")
		}
		size := binary.BigEndian.Uint32(fields[0])
		if size > maxFrame-1 {
			return 0, fmt.Errorf("expand output exceeds frame bound")
		}
		result := curve.ShakeProfile().Expand(int(size), string(fields[1]), fields[2:]...)
		if len(result) != int(size) {
			return 0, fmt.Errorf("unexpected expand output length")
		}
		out[0] = 1
		copy(out[1:], result)
		return 1 + len(result), nil
	case 1:
		if len(fields) != 3 || len(fields[0]) != 66 || len(fields[2]) != 32 {
			return 0, fmt.Errorf("invalid sign fields")
		}
		sig, ok := curve.ShakeProfile().Sign([66]byte(fields[0]), fields[1], [32]byte(fields[2]))
		if !ok {
			return 1, nil
		}
		out[0] = 1
		copy(out[1:], sig[:])
		return 133, nil
	case 2:
		if len(fields) != 3 || len(fields[0]) != 66 || len(fields[2]) != 132 {
			return 0, fmt.Errorf("invalid verify fields")
		}
		if curve.ShakeProfile().Verify([66]byte(fields[0]), fields[1], [132]byte(fields[2])) {
			out[0] = 1
		}
		return 1, nil
	case 3:
		if len(fields) != 3 || len(fields[1])%4 != 0 || len(fields[2]) != 1 {
			return 0, fmt.Errorf("invalid HD fields")
		}
		count := len(fields[1]) / 4
		neuter := int(fields[2][0])
		if neuter != 255 && neuter > count {
			return 0, fmt.Errorf("HD neuter depth exceeds path")
		}
		key, err := bip32.NewMaster(fields[0])
		if err != nil {
			return 1, nil
		}
		// Integer-range loops require Go >= 1.22 (the pin needs >= 1.24).
		for depth := range count + 1 {
			if depth == neuter && neuter != 255 {
				key, err = key.Neuter()
				if err != nil {
					return 1, nil
				}
			}
			if depth < count {
				key, err = key.Derive(binary.BigEndian.Uint32(fields[1][4*depth:]))
				if err != nil {
					return 1, nil
				}
			}
		}
		pub, err := key.ECPubKey()
		if err != nil {
			return 0, fmt.Errorf("successful HD key has invalid public key: %w", err)
		}
		packed, chain := pub.SerializePacked(), key.ChainCode()
		if len(packed) != 66 || len(chain) != 64 {
			return 0, fmt.Errorf("unexpected HD serialization length")
		}
		clear(out[1:198])
		out[1] = 1
		if key.IsPrivate() {
			secret, err := key.ECPrivKey()
			if err != nil {
				return 0, fmt.Errorf("successful HD key has invalid secret: %w", err)
			}
			serialized := secret.Serialize()
			if len(serialized) != 66 {
				return 0, fmt.Errorf("unexpected HD secret length")
			}
			out[1] = 0
			copy(out[2:68], serialized)
		}
		copy(out[68:134], packed)
		copy(out[134:198], chain)
		out[0] = 1
		return 198, nil
	default:
		return 0, fmt.Errorf("unknown opcode %d", op)
	}
}

func serve() error {
	var header [4]byte
	var request [maxFrame]byte
	var response [maxFrame + 4]byte
	var fields [maxFrame / 4][]byte
	for {
		n, err := io.ReadFull(os.Stdin, header[:])
		if err == io.EOF && n == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading request length: %w", err)
		}
		size := binary.BigEndian.Uint32(header[:])
		if size == 0 || size > maxFrame {
			return fmt.Errorf("invalid request frame length %d", size)
		}
		body := request[:int(size)]
		if _, err := io.ReadFull(os.Stdin, body); err != nil {
			return fmt.Errorf("reading request body: %w", err)
		}
		count := 0
		for remaining := body[1:]; len(remaining) != 0; {
			if len(remaining) < 4 {
				return fmt.Errorf("truncated field length")
			}
			length := binary.BigEndian.Uint32(remaining[:4])
			remaining = remaining[4:]
			if uint64(length) > uint64(len(remaining)) || count == len(fields) {
				return fmt.Errorf("invalid field length")
			}
			fields[count] = remaining[:int(length)]
			count++
			remaining = remaining[int(length):]
		}
		n, err = execute(body[0], fields[:count], response[4:])
		if err != nil {
			return err
		}
		if n < 1 || n > maxFrame {
			return fmt.Errorf("invalid response length %d", n)
		}
		binary.BigEndian.PutUint32(response[:4], uint32(n))
		for remaining := response[:n+4]; len(remaining) != 0; {
			written, err := os.Stdout.Write(remaining)
			if err != nil {
				return fmt.Errorf("writing response: %w", err)
			}
			if written == 0 {
				return io.ErrShortWrite
			}
			remaining = remaining[written:]
		}
	}
}

func main() {
	if err := serve(); err != nil {
		fmt.Fprintln(os.Stderr, "p521 fuzz Go oracle infrastructure:", err)
		os.Exit(1)
	}
}
