package http3

import (
	"errors"
	"fmt"
	"io"
)

// maxQPACKEncoderString bounds a name or value on the peer's encoder stream.
// It is the dynamic table capacity the decoder (qpack.NewDecoder) allows: an
// entry larger than the table cannot be inserted (RFC 9204, 4.3.1), so a
// longer string is an encoder stream error rather than something to buffer.
const maxQPACKEncoderString = 64 << 10

// readQPACKEncoderStream reads the peer's encoder stream until it ends, handing
// handle whole instructions only. A read returns whatever bytes have arrived,
// which can end inside an instruction (a long Set-Cookie value inserted into
// the dynamic table spans several reads), so the start of an instruction still
// arriving is kept and completed by the reads after. handle is the decoder's,
// which takes a slice of whole instructions and fails on a partial one.
//
// It returns the read error that ended the stream (nil at io.EOF), or the error
// of an instruction that is malformed or that handle refused.
func readQPACKEncoderStream(r io.Reader, handle func([]byte) error) (readErr, err error) {
	buf := make([]byte, 4096)
	var pending []byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			whole, err := wholeQPACKEncoderInstructions(pending)
			if err != nil {
				return nil, err
			}
			if whole > 0 {
				if err := handle(pending[:whole]); err != nil {
					return nil, err
				}
				pending = append(pending[:0], pending[whole:]...)
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return nil, nil
			}
			return rerr, nil
		}
	}
}

// wholeQPACKEncoderInstructions returns how many leading bytes of p are whole
// encoder instructions (RFC 9204, 4.3); the bytes after them are the start of
// one still arriving.
func wholeQPACKEncoderInstructions(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		size, err := qpackEncoderInstructionSize(p[n:])
		if err != nil || size == 0 {
			return n, err
		}
		n += size
	}
	return n, nil
}

// qpackEncoderInstructionSize returns the length of the instruction p starts
// with, or 0 when p holds only part of it.
func qpackEncoderInstructionSize(p []byte) (int, error) {
	var rest []byte
	var whole bool
	var err error
	switch {
	case p[0]&0x80 != 0: // Insert with Name Reference: 1Txxxxxx index, then the value
		if _, rest, whole, err = qpackPrefixedInt(p, 6); whole && err == nil {
			rest, whole, err = skipQPACKString(rest, 7)
		}
	case p[0]&0x40 != 0: // Insert with Literal Name: 01Hxxxxx name, then the value
		if rest, whole, err = skipQPACKString(p, 5); whole && err == nil {
			rest, whole, err = skipQPACKString(rest, 7)
		}
	default: // Set Dynamic Table Capacity (001xxxxx) or Duplicate (000xxxxx)
		_, rest, whole, err = qpackPrefixedInt(p, 5)
	}
	if err != nil || !whole {
		return 0, err
	}
	return len(p) - len(rest), nil
}

// skipQPACKString skips a string literal whose length has an n-bit prefix
// (the Huffman flag is the bit above it).
func skipQPACKString(p []byte, n uint8) (rest []byte, whole bool, err error) {
	length, rest, whole, err := qpackPrefixedInt(p, n)
	if err != nil || !whole {
		return nil, false, err
	}
	if length > maxQPACKEncoderString {
		return nil, false, fmt.Errorf("QPACK encoder stream: a %d-byte string, larger than the dynamic table", length)
	}
	if uint64(len(rest)) < length {
		return nil, false, nil
	}
	return rest[length:], true, nil
}

var errQPACKIntOverflow = errors.New("QPACK encoder stream: integer overflow")

// qpackPrefixedInt reads an integer with an n-bit prefix (RFC 7541, 5.1) off
// the start of p; whole is false when p ends inside it.
func qpackPrefixedInt(p []byte, n uint8) (v uint64, rest []byte, whole bool, err error) {
	if len(p) == 0 {
		return 0, nil, false, nil
	}
	maxPrefix := uint64(1)<<n - 1
	v = uint64(p[0]) & maxPrefix
	if v < maxPrefix {
		return v, p[1:], true, nil
	}
	for i, shift := 1, uint(0); i < len(p); i, shift = i+1, shift+7 {
		if shift > 56 {
			return 0, nil, false, errQPACKIntOverflow
		}
		v += uint64(p[i]&0x7f) << shift
		if p[i]&0x80 == 0 {
			return v, p[i+1:], true, nil
		}
	}
	return 0, nil, false, nil
}
