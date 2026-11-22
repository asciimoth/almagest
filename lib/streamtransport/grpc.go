package streamtransport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Xray's Tun RPC carries a protobuf Hunk. Its only field is bytes data = 1,
// which has the same encoding as BytesValue.
type hunkReader struct {
	source  io.Reader
	pending bytes.Reader
}

func (r *hunkReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for r.pending.Len() == 0 {
		var header [5]byte
		if _, err := io.ReadFull(r.source, header[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(header[1:])
		if header[0] != 0 || size > 4<<20 {
			return 0, errors.New("invalid gRPC message header")
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(r.source, payload); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		var hunk wrapperspb.BytesValue
		if err := proto.Unmarshal(payload, &hunk); err != nil {
			return 0, err
		}
		r.pending.Reset(hunk.Value)
	}
	return r.pending.Read(b)
}

type hunkWriter struct{ dest io.Writer }

var errPartialHunk = errors.New("incomplete gRPC message")

func (w hunkWriter) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		size := min(len(b), 64<<10)
		frame, err := proto.MarshalOptions{}.MarshalAppend(make([]byte, 5), wrapperspb.Bytes(b[:size]))
		if err != nil {
			return written, err
		}
		binary.BigEndian.PutUint32(frame[1:], uint32(len(frame)-5))
		n, err := w.dest.Write(frame)
		if n != len(frame) {
			if err == nil {
				err = io.ErrShortWrite
			}
			if n != 0 {
				err = errors.Join(errPartialHunk, err)
			}
			return written, err
		}
		written += size
		if err != nil {
			return written, err
		}
		b = b[size:]
	}
	return written, nil
}
