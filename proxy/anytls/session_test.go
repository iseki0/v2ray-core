package anytls

import (
	"bytes"
	"io"
	gonet "net"
	"testing"

	"github.com/v2fly/v2ray-core/v5/common/buf"
	"github.com/v2fly/v2ray-core/v5/common/net"
)

func TestStreamDistinguishesPeerFINFromBrokenSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frames []byte
		end    error
	}{
		{"peer FIN", appendFrame(appendFrame(nil, cmdPush, 1, []byte("reply")), cmdFIN, 1, nil), nil},
		{"broken session", appendFrame(nil, cmdPush, 1, []byte("reply")), io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := gonet.Pipe()
			defer local.Close()
			go func() {
				defer peer.Close()
				_, _ = peer.Write(tc.frames)
			}()
			stream := &stream{session: &wireSession{conn: local}, id: 1}
			data, err := io.ReadAll(stream)
			if err != tc.end || string(data) != "reply" {
				t.Fatalf("read %q, %v; want reply and %v", data, err, tc.end)
			}
			if stream.finished.Load() != (tc.end == nil) {
				t.Fatal("a broken session must not be eligible for reuse")
			}
		})
	}
}

func TestUDPDatagramsRemainSeparate(t *testing.T) {
	packets := [][]byte{[]byte("hello"), bytes.Repeat([]byte{0x7d}, buf.Size+1)}
	var wire bytes.Buffer
	for _, packet := range packets {
		if err := (datagramWriter{&wire}).WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(packet)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, packet := range packets {
		buffers, err := (datagramReader{&wire}).ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		if len(buffers) != 1 || !bytes.Equal(buffers[0].Bytes(), packet) {
			t.Fatal("incorrect UDP datagram boundary")
		}
		buf.ReleaseMulti(buffers)
	}
}

func TestValidateIncompleteServerAddress(t *testing.T) {
	if Validate(&ClientConfig{Address: &net.IPOrDomain{}, Port: 443, Password: "test"}) == nil {
		t.Fatal("accepted an empty protobuf server address")
	}
}
