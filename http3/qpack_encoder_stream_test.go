package http3

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/sardanioss/qpack"
	"github.com/stretchr/testify/require"
)

// encoderStream is what a server's QPACK encoder sends ahead of a response
// that sets a long cookie: the table's capacity, the cookie inserted under a
// literal name, an insert by static name reference, and a duplicate.
func encoderStream(cookie string) []byte {
	b := appendQPACKPrefixedInt(nil, 5, 0x20, 16<<10) // Set Dynamic Table Capacity
	b = appendQPACKPrefixedInt(b, 5, 0x40, uint64(len("set-cookie")))
	b = append(b, "set-cookie"...)
	b = appendQPACKPrefixedInt(b, 7, 0x00, uint64(len(cookie)))
	b = append(b, cookie...)
	b = appendQPACKPrefixedInt(b, 6, 0xc0, 2) // static ":path"
	b = appendQPACKPrefixedInt(b, 7, 0x00, uint64(len("/cart")))
	b = append(b, "/cart"...)
	return appendQPACKPrefixedInt(b, 5, 0x00, 1) // Duplicate the cookie
}

// splitReader returns p in two reads, the first ending at cut.
type splitReader struct {
	p   []byte
	cut int
}

func (r *splitReader) Read(b []byte) (int, error) {
	if len(r.p) == 0 {
		return 0, io.EOF
	}
	n := len(r.p)
	if r.cut > 0 {
		n, r.cut = r.cut, 0
	}
	n = copy(b, r.p[:n])
	r.p = r.p[n:]
	return n, nil
}

// An instruction that a read ends inside (a ~1.3 KB Set-Cookie, as Kmart's
// API inserts) is completed by the next read, at whatever byte the read ends.
// Each piece went to the decoder alone, which failed the partial instruction
// with io.ErrUnexpectedEOF, and the connection was closed with
// QPACK_DECOMPRESSION_FAILED.
func TestAnEncoderInstructionSplitAcrossReadsIsInserted(t *testing.T) {
	stream := encoderStream("ko_token=" + strings.Repeat("x", 1300))
	for cut := 1; cut < len(stream); cut++ {
		decoder := qpack.NewDecoder()
		readErr, err := readQPACKEncoderStream(&splitReader{p: stream, cut: cut}, decoder.ProcessEncoderInstructions)
		require.NoError(t, readErr)
		require.NoError(t, err, "cut at byte %d", cut)
		require.Equal(t, uint64(3), decoder.InsertCount(), "cut at byte %d", cut)
	}
	decoder := qpack.NewDecoder()
	readErr, err := readQPACKEncoderStream(iotest.OneByteReader(bytes.NewReader(stream)), decoder.ProcessEncoderInstructions)
	require.NoError(t, readErr)
	require.NoError(t, err)
	require.Equal(t, uint64(3), decoder.InsertCount())
}

// The handler sees whole instructions only, each once, however the stream is read.
func TestTheHandlerIsGivenWholeInstructionsOnce(t *testing.T) {
	stream := encoderStream("sid=" + strings.Repeat("y", 5000)) // longer than one 4096-byte read
	var handed []byte
	readErr, err := readQPACKEncoderStream(iotest.HalfReader(bytes.NewReader(stream)), func(p []byte) error {
		n, err := wholeQPACKEncoderInstructions(p)
		require.NoError(t, err)
		require.Equal(t, len(p), n, "a partial instruction was handed over")
		handed = append(handed, p...)
		return nil
	})
	require.NoError(t, readErr)
	require.NoError(t, err)
	require.Equal(t, stream, handed)
}

func TestAMalformedEncoderStreamIsAnError(t *testing.T) {
	for name, stream := range map[string][]byte{
		"an integer past 64 bits":            append([]byte{0x3f}, bytes.Repeat([]byte{0xff}, 10)...),
		"a string larger than the table":     appendQPACKPrefixedInt([]byte{0x40 | 1, 'a'}, 7, 0x00, 1<<20),
		"a name reference larger than table": appendQPACKPrefixedInt(appendQPACKPrefixedInt(nil, 6, 0xc0, 2), 7, 0x00, 1<<17),
	} {
		_, err := readQPACKEncoderStream(bytes.NewReader(stream), func([]byte) error { return nil })
		require.Error(t, err, name)
	}
	_, err := readQPACKEncoderStream(bytes.NewReader([]byte{0x00}), func([]byte) error { return io.ErrUnexpectedEOF })
	require.ErrorIs(t, err, io.ErrUnexpectedEOF, "the handler's refusal")
}
