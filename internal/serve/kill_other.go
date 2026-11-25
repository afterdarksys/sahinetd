//go:build !linux

package serve

// killAs: elsewhere every child runs as the daemon (drop_unsupported), so
// this is never reached with another uid.
func killAs(pid, uid int) error {
	return signalGroup(pid)
}
