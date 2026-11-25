//go:build linux

package main

import (
	"errors"
	"os"
	"strconv"
)

// samePrograms checks that pid runs the same executable as this process.
func samePrograms(pid int) error {
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return err
	}
	other, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil || !os.SameFile(self, other) {
		return errors.New("pid_mismatch")
	}
	return nil
}
