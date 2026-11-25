package lease

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

type sharedVector struct {
	Public  string `json:"public_raw_b64"`
	Host    string `json:"host_id"`
	Payload string `json:"payload"`
	Now     int64  `json:"now_ms"`
	Seq     int64  `json:"seq"`
	TableV1 string `json:"table_v1"`
	Lease   Lease  `json:"lease"`
}

// The SystemAPI-issued vectors, byte-identical in both repositories
// (controlplane/testdata there): the v2 table with a pinned seq, and the v1
// table, verify, split and parse here.
func TestSystemAPIListenVector(t *testing.T) {
	for _, name := range []string{"testdata/listen-vector.json", "testdata/listen-vector-v1.json"} {
		var v sharedVector
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		pub, err := base64.StdEncoding.DecodeString(v.Public)
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(v.Now)
		if err = Verify(ed25519.PublicKey(pub), &v.Lease, v.Host, v.Payload, now); err != nil {
			t.Fatal(name, err)
		}
		table, seq, v2, err := SplitSeq(v.Payload)
		if err != nil {
			t.Fatal(name, err)
		}
		rows, err := Parse(table)
		if err != nil {
			t.Fatal(name, err)
		}
		if err = Verify(ed25519.PublicKey(pub), &v.Lease, v.Host, v.Payload+"\n", now); err == nil {
			t.Fatal(name, "tamper accepted")
		}
		if !strings.HasSuffix(name, "v1.json") {
			if !v2 || seq != 1800000000000000 || seq != v.Seq || table != v.TableV1 || len(rows) != 1 || rows[0].Name != "proxy" {
				t.Fatalf("v2 vector: v2=%v seq=%d rows=%d", v2, seq, len(rows))
			}
			if !SeqWindowOK(seq, v.Lease.ExpiresUnix) {
				t.Fatal("v2 vector seq outside its lease's window")
			}
			if again, err := SeqTable(table, seq); err != nil || again != v.Payload {
				t.Fatalf("SeqTable does not rebuild the payload: %q %v", again, err)
			}
			if err = Verify(ed25519.PublicKey(pub), &v.Lease, v.Host, strings.Replace(v.Payload, "seq=1800000000000000", "seq=1800000000000001", 1), now); err == nil {
				t.Fatal("a changed seq verified")
			}
		} else if v2 || seq != 0 {
			t.Fatalf("v1 vector split as v2")
		}
	}
}
