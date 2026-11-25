//go:build !linux

package main

// samePrograms cannot read another process's executable here; the pid
// file's owner and mode checks are the only guard.
func samePrograms(int) error { return nil }
