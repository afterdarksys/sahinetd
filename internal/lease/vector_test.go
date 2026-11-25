package lease

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestSystemAPIListenVector(t *testing.T) {
	var v struct {
		Public  string `json:"public_raw_b64"`
		Host    string `json:"host_id"`
		Payload string `json:"payload"`
		Now     int64  `json:"now_ms"`
		Lease   Lease  `json:"lease"`
	}
	b, err := os.ReadFile("testdata/listen-vector.json")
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
	if err = Verify(ed25519.PublicKey(pub), &v.Lease, v.Host, v.Payload, time.UnixMilli(v.Now)); err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(v.Payload); err != nil {
		t.Fatal(err)
	}
	if err = Verify(ed25519.PublicKey(pub), &v.Lease, v.Host, v.Payload+"\n", time.UnixMilli(v.Now)); err == nil {
		t.Fatal("tamper accepted")
	}
}
