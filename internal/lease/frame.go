package lease

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// Threats: a grant frame is untrusted bytes on a Unix socket. The length is
// capped, the JSON rejects unknown fields, and this file does not check the
// signature. Verify does that. A short read is malformed. A length of 0 or
// above MaxFrame is oversized.

type grantBody struct {
	Lease   Lease  `json:"lease"`
	Payload string `json:"payload"`
}

// EncodeFrame returns a 4-byte big-endian length and the JSON body.
func EncodeFrame(l Lease, payload string) ([]byte, error) {
	body, err := json.Marshal(grantBody{Lease: l, Payload: payload})
	if err != nil {
		return nil, errors.New("malformed")
	}
	if len(body) == 0 || len(body) > MaxFrame {
		return nil, errors.New("oversized")
	}
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)))
	copy(out[4:], body)
	return out, nil
}

// DecodeFrame checks the length prefix and decodes one grant body.
func DecodeFrame(frame []byte) (Lease, string, error) {
	if len(frame) < 4 {
		return Lease{}, "", errors.New("malformed")
	}
	n := binary.BigEndian.Uint32(frame[:4])
	if n == 0 || n > MaxFrame {
		return Lease{}, "", errors.New("oversized")
	}
	if uint32(len(frame)-4) != n {
		return Lease{}, "", errors.New("malformed")
	}
	return decodeBody(frame[4:])
}

// ReadFrame reads one length-prefixed frame. A short body is malformed.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, errors.New("malformed")
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, errors.New("oversized")
	}
	buf := make([]byte, 4+int(n))
	copy(buf[:4], hdr[:])
	if _, err := io.ReadFull(r, buf[4:]); err != nil {
		return nil, errors.New("malformed")
	}
	return buf, nil
}

func decodeBody(b []byte) (Lease, string, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var g grantBody
	if err := dec.Decode(&g); err != nil {
		return Lease{}, "", errors.New("malformed")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Lease{}, "", errors.New("malformed")
	}
	return g.Lease, g.Payload, nil
}
