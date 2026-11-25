//go:build !linux

package serve

import "os"

// The privilege tests are Linux-only; these modes exist only there.
func runProbe([]string)    { os.Exit(2) }
func runPrivDaemon(string) { os.Exit(2) }
