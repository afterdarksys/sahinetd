//go:build linux

package serve

import (
	"github.com/afterdarksys/sinetd/internal/config"
	"strconv"
	"testing"
)

func TestCredentialBounds(t *testing.T) {
	for _, text := range []string{"4294967295", "4294967296", "9999999999"} {
		n, err := strconv.Atoi(text)
		if err != nil {
			continue
		}
		if _, err = procAttr(config.Service{UID: n, GID: 0}); err == nil {
			t.Fatalf("accepted uid %s", text)
		}
		if _, err = procAttr(config.Service{UID: 0, GID: n}); err == nil {
			t.Fatalf("accepted gid %s", text)
		}
	}
	if _, err := procAttr(config.Service{UID: -1, GID: -1}); err != nil {
		t.Fatal(err)
	}
}
