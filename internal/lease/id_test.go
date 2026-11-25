package lease

import (
	"strconv"
	"testing"
)

func TestIDBounds(t *testing.T) {
	for _, raw := range []string{"4294967295", "4294967296", "9999999999"} {
		if _, err := parseID(raw); err == nil {
			t.Fatalf("accepted reserved/overflow ID %s", raw)
		}
	}
	for _, raw := range []string{"0", "65532"} {
		if _, err := parseID(raw); err != nil {
			t.Fatalf("valid ID %s: %v", raw, err)
		}
	}
	if strconv.IntSize == 64 {
		if _, err := parseID("4294967294"); err != nil {
			t.Fatal(err)
		}
	}
}
