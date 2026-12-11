package anytls

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/v2fly/v2ray-core/v5/common/buf"
)

// The connected form of UDP-over-TCP v2 keeps one destination per stream.
type datagramWriter struct{ writer io.Writer }

func (w datagramWriter) WriteMultiBuffer(buffers buf.MultiBuffer) error {
	defer buf.ReleaseMulti(buffers)
	for _, b := range buffers {
		if b == nil {
			continue
		}
		if b.Len() > maxFrameSize {
			return errors.New("AnyTLS UDP datagram is too large")
		}
		payload := make([]byte, 2, 2+int(b.Len()))
		binary.BigEndian.PutUint16(payload, uint16(b.Len()))
		if _, err := w.writer.Write(append(payload, b.Bytes()...)); err != nil {
			return err
		}
	}
	return nil
}

type datagramReader struct{ reader io.Reader }

func (r datagramReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	var length [2]byte
	if _, err := io.ReadFull(r.reader, length[:]); err != nil {
		return nil, err
	}
	b := buf.NewWithSize(int32(binary.BigEndian.Uint16(length[:])))
	if _, err := b.ReadFullFrom(r.reader, int32(binary.BigEndian.Uint16(length[:]))); err != nil {
		b.Release()
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf.MultiBuffer{b}, nil
}
