//go:build linux && !386 && !arm

package serve

import "syscall"

// sysSetresuid takes 32-bit ids on this architecture.
const sysSetresuid = syscall.SYS_SETRESUID

// keepID is -1 as the kernel reads a uid_t: unchanged.
const keepID = ^uintptr(0)
