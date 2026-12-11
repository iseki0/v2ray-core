package anytls

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/v2fly/v2ray-core/v5/transport/internet"
)

const (
	cmdWaste = iota
	cmdSYN
	cmdPush
	cmdFIN
	cmdSettings
	cmdAlert
	cmdPadding
	cmdSYNACK
	cmdHeartRequest
	cmdHeartResponse
	cmdServerSettings

	frameHeaderSize = 7
	maxFrameSize    = 65535
)

type wireSession struct {
	conn          internet.Connection
	padding       *paddingScheme
	updatePadding func(*paddingScheme)
	writeMu       sync.Mutex
	closeOnce     sync.Once
	writeErr      error
	packet        int
	streamID      uint32
	peerVersion2  bool
	idleSince     time.Time
	sequence      uint64
}

func (s *wireSession) close() {
	s.closeOnce.Do(func() { _ = s.conn.Close() })
}

func appendFrame(dst []byte, command byte, id uint32, payload []byte) []byte {
	dst = append(dst, command)
	dst = binary.BigEndian.AppendUint32(dst, id)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

func (s *wireSession) write(data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.writeLocked(data)
}

// Each call represents one logical TLS write before applying the negotiated padding.
func (s *wireSession) writeLocked(data []byte) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	if s.packet < s.padding.stop {
		index := s.packet
		s.packet++
		for _, rule := range s.padding.rules[index] {
			if rule.check {
				if len(data) == 0 {
					return nil
				}
				continue
			}
			size := rule.size()
			if size == 0 {
				continue
			}
			if len(data) > size {
				if err := s.writeRecord(data[:size]); err != nil {
					return err
				}
				data = data[size:]
				continue
			}
			if space := size - len(data); space >= frameHeaderSize {
				data = appendFrame(data, cmdWaste, 0, make([]byte, space-frameHeaderSize))
			}
			if len(data) > 0 {
				if err := s.writeRecord(data); err != nil {
					return err
				}
				data = nil
			}
		}
	}
	if len(data) > 0 {
		return s.writeRecord(data)
	}
	return nil
}

func (s *wireSession) writeRecord(data []byte) error {
	n, err := s.conn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		s.writeErr = err
	}
	return err
}

type stream struct {
	session  *wireSession
	id       uint32
	pending  []byte
	finished atomic.Bool
}

type serverRejection struct{ message string }

func (e serverRejection) Error() string { return e.message }

func (s *wireSession) open(header []byte, clientName string) (*stream, error) {
	if s.streamID == ^uint32(0) {
		return nil, errors.New("AnyTLS session stream IDs exhausted")
	}
	s.streamID++
	var opening []byte
	if s.streamID == 1 {
		settings := "v=2\nclient=" + clientName + "\npadding-md5=" + s.padding.digest
		opening = appendFrame(nil, cmdSettings, 0, []byte(settings))
	}
	opening = appendFrame(opening, cmdSYN, s.streamID, nil)
	opening = appendFrame(opening, cmdPush, s.streamID, header)
	if err := s.write(opening); err != nil {
		return nil, err
	}
	return &stream{session: s, id: s.streamID}, nil
}

func (st *stream) Write(p []byte) (int, error) {
	s := st.session
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if st.finished.Load() {
		return 0, io.ErrClosedPipe
	}
	var written int
	for len(p) != 0 {
		size := min(len(p), maxFrameSize)
		if err := s.writeLocked(appendFrame(nil, cmdPush, st.id, p[:size])); err != nil {
			return written, err
		}
		written += size
		p = p[size:]
	}
	return written, nil
}

func (st *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(st.pending) == 0 {
		_, data, err := st.receive()
		if err != nil {
			return 0, err
		}
		st.pending = data
	}
	n := copy(p, st.pending)
	st.pending = st.pending[n:]
	return n, nil
}

func (st *stream) confirm() error {
	command, payload, err := st.receive()
	if err != nil {
		return err
	}
	if command == cmdPush {
		st.pending = payload
	}
	return nil
}

// receive consumes control frames and returns the next event for this stream.
func (st *stream) receive() (byte, []byte, error) {
	s := st.session
	if st.finished.Load() {
		return cmdFIN, nil, io.EOF
	}
	for {
		var header [frameHeaderSize]byte
		if _, err := io.ReadFull(s.conn, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
		command := header[0]
		id := binary.BigEndian.Uint32(header[1:5])
		payload := make([]byte, binary.BigEndian.Uint16(header[5:]))
		if _, err := io.ReadFull(s.conn, payload); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
		switch command {
		case cmdWaste, cmdHeartResponse:
		case cmdHeartRequest:
			if err := s.write(appendFrame(nil, cmdHeartResponse, id, nil)); err != nil {
				return 0, nil, err
			}
		case cmdServerSettings:
			for _, setting := range strings.Split(string(payload), "\n") {
				if value, ok := strings.CutPrefix(setting, "v="); ok {
					version, _ := strconv.Atoi(value)
					s.peerVersion2 = version >= 2
				}
			}
		case cmdPadding:
			if padding, err := parsePadding(string(payload)); err == nil {
				s.updatePadding(padding)
			}
		case cmdAlert:
			return 0, nil, serverRejection{fmt.Sprintf("AnyTLS server alert: %q", payload)}
		case cmdPush, cmdSYNACK, cmdFIN:
			if id != st.id {
				continue
			}
			switch command {
			case cmdFIN:
				st.finished.Store(true)
				return command, nil, io.EOF
			case cmdSYNACK:
				if len(payload) != 0 {
					return command, nil, serverRejection{fmt.Sprintf("AnyTLS target rejected: %q", payload)}
				}
			}
			return command, payload, nil
		default:
			return 0, nil, fmt.Errorf("unknown AnyTLS command %d", command)
		}
	}
}
