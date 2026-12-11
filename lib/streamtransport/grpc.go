package streamtransport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"mime"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func grpcProtoContentType(value string) string {
	mediaType, _, err := mime.ParseMediaType(value)
	if err == nil && (mediaType == "application/grpc" || mediaType == "application/grpc+proto") {
		return mediaType
	}
	return ""
}

// Xray's Tun RPC carries a protobuf Hunk. Its only field is bytes data = 1,
// which has the same encoding as BytesValue.
type hunkReader struct {
	source  io.Reader
	pending bytes.Reader
	multi   bool
	header  [5]byte
	payload []byte
	offset  int
}

func (r *hunkReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for r.pending.Len() == 0 {
		payload, err := r.readRecord()
		if err != nil {
			return 0, err
		}
		if r.multi {
			data, err := multiHunkData(payload)
			if err != nil {
				return 0, err
			}
			r.pending.Reset(data)
			continue
		}
		var hunk wrapperspb.BytesValue
		if err := proto.Unmarshal(payload, &hunk); err != nil {
			return 0, err
		}
		r.pending.Reset(hunk.Value)
	}
	return r.pending.Read(b)
}

// Retain partial headers and payloads when a stream read times out.
func (r *hunkReader) readRecord() ([]byte, error) {
	if r.payload == nil {
		n, err := io.ReadFull(r.source, r.header[r.offset:])
		r.offset += n
		if err != nil {
			if err == io.EOF && r.offset != 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		size := binary.BigEndian.Uint32(r.header[1:])
		if r.header[0] != 0 || size > 4<<20 {
			return nil, errors.New("invalid gRPC message header")
		}
		r.payload, r.offset = make([]byte, size), 0
	}
	n, err := io.ReadFull(r.source, r.payload[r.offset:])
	r.offset += n
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	payload := r.payload
	r.payload, r.offset = nil, 0
	return payload, nil
}

// MultiHunk has a repeated bytes field numbered 1. Compact its values
// into the existing message buffer before exposing them to the stream.
func multiHunkData(payload []byte) ([]byte, error) {
	data := payload[:0]
	for len(payload) > 0 {
		num, typ, n := protowire.ConsumeTag(payload)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		payload = payload[n:]
		if num == 1 && typ == protowire.BytesType {
			value, size := protowire.ConsumeBytes(payload)
			if size < 0 {
				return nil, protowire.ParseError(size)
			}
			data = append(data, value...)
			payload = payload[size:]
		} else {
			size := protowire.ConsumeFieldValue(num, typ, payload)
			if size < 0 {
				return nil, protowire.ParseError(size)
			}
			payload = payload[size:]
		}
	}
	return data, nil
}

type hunkWriter struct {
	dest  io.Writer
	multi bool
}

var errPartialHunk = errors.New("incomplete gRPC message")

func (w hunkWriter) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		size := min(len(b), 64<<10)
		frame := make([]byte, 5, 5+size+32)
		chunk := b[:size]
		for len(chunk) > 0 {
			n := len(chunk)
			if w.multi {
				n = min(n, 8192)
			}
			frame = protowire.AppendTag(frame, 1, protowire.BytesType)
			frame = protowire.AppendBytes(frame, chunk[:n])
			chunk = chunk[n:]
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
