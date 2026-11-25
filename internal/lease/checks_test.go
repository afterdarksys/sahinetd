package lease_test

import (
	"encoding/binary"
	"testing"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Review 1 untested checks: a public bind with no allow list is refused in
// the signed table itself, not only when it is materialized.
func TestTablePublicBindNeedsAllow(t *testing.T) {
	r := minRow("echo")
	r.Bind, r.Allow = "public", nil
	if _, err := lease.Canonical([]lease.Row{r}); code(err) != "public_allow" {
		t.Fatalf("public bind, no allow: %v", err)
	}
	r.Allow = []string{"10.0.0.0/8"}
	if _, err := lease.Canonical([]lease.Row{r}); err != nil {
		t.Fatalf("public bind with allow: %v", err)
	}
}

// Review 1 untested checks: a grant frame with a field the decoder does
// not know is malformed, so no extra field can ride in beside the lease.
func TestGrantFrameRefusesUnknownField(t *testing.T) {
	for name, body := range map[string]string{
		"top level": `{"lease":{},"payload":"","extra":1}`,
		"in lease":  `{"lease":{"extra":1},"payload":""}`,
	} {
		frame := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
		copy(frame[4:], body)
		if _, _, err := lease.DecodeFrame(frame); code(err) != "malformed" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
